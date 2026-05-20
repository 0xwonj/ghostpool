//! Scenario harness for GhostPool integration and experiment runs.
//!
//! The harness models one shared chain/validator environment with many
//! independent user clients. Backends provide chain events, public anchors, and
//! exact-block private witnesses; users provide signed transactions and their
//! own local signing witness boundary.

pub mod artifact;
pub mod backend;
pub mod clock;
pub mod error;
pub mod orchestrator;
pub mod proof_cost;
pub mod prover;
pub mod runtime;
pub mod scenario;
pub mod tx_source;
pub mod user;
pub mod workload;

pub use artifact::{
    AccountStateRecord, ArtifactFileValidation, BlockLifecycleRecord, CalibrationArtifact,
    CalibrationSampleRecord, ChainEventRecord, ClaimBoundary, CountReconciliation, ErrorRecord,
    FilteringRecord, HarnessArtifactBundle, HarnessManifest, HarnessRunDescriptor,
    HarnessStreamConfigRecord, HarnessSummary, HostMetadata, InclusionCandidateRecord,
    InclusionRecord, LifecycleRecorder, LifecycleRecords, MetricRecord,
    OpenedPayloadDiagnosticRecord, OpeningLifecycleRecord, PaperClaims, PoolMetricsRecord,
    ProjectionLinkRecord, RecordedBlockEventRecord, ReplayEnvelopeExpectation, ReplayInputRecord,
    RethLiveSubmitSourceRecord, SchedulerDecisionRecord, StepMeasurement, TxLifecycleRecord,
    ValidationGate, ValidationReport, ValidationStatus, VerifierQueueRecord,
    WitnessLifecycleRecord, WorkloadEventRecord, build_metrics, checked_in_artifact_schema_text,
    reth_live_submit_evidence_records_hash, structured_claims, validate_bundle,
    validate_json_file_against_schema_text, validate_json_value_against_schema_text,
    write_artifact_bundle,
};
pub use backend::{
    AnchorPolicy, BackendCapabilities, ChainBackendKind, HarnessBackend, LocalBackend, LocalEnv,
    LocalUserSpec, RecordedBackend, SharedSignerWitnessProvider, SharedWitnessProvider,
    generated_user_signing_scalar,
};
pub use clock::{ClockDriver, ClockMode, ScheduledEvent, WorkloadEventKind, sort_events};
pub use error::{HarnessError, HarnessResult};
pub use orchestrator::{
    ExperimentMatrixRow, ExperimentOrchestrator, ExperimentOrchestratorConfig, ExperimentPlan,
    OrchestratorError,
};
pub use proof_cost::{
    LogicalDelayModel, ProofCorpusEntry, ProofCorpusMetadata, ProofCostController,
    VerifierQueueMeasurement, VerifierQueueMonitor, VerifierQueueSnapshot,
    parse_proof_corpus_sampling_seed, proof_corpus_hash, proof_corpus_sampling_label,
};
pub use prover::HarnessLeafProver;
pub use runtime::{HarnessRunConfig, HarnessRuntime};
pub use scenario::{
    AdversarialConfig, AdversarialScenario, FixedEncryptionRng, LocalBaseFeePolicy,
    LocalBuilderPolicy, LocalStreamClockMode, LocalStreamConfig, LocalStreamScenario,
    RetentionConfig, RetentionConfirmationKind, RetentionScenario, RethLiveConfig,
    RethLiveScenario, Scenario, ScenarioReport, Workload, WorkloadKind,
};
pub use tx_source::{
    GeneratedEip1559TxConfig, GeneratedEip1559TxSource, SignedTxSource, StaticSignedTxSource,
    TxSourceContext, TxSourceOutput,
};
pub use user::{HarnessUser, HarnessUserManifest, HarnessUserTxRequest};
pub use workload::{
    ArrivalModel, GeneratedWorkload, WorkloadGenerationError, WorkloadGenerator,
    WorkloadGeneratorConfig, WorkloadMix,
};

#[cfg(feature = "json-rpc")]
pub use backend::JsonRpcHarnessBackend;
#[cfg(feature = "reth")]
pub use backend::RethHarnessBackend;

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use alloy_primitives::{B256, Bytes, U256, address};
    use ghostpool_chain::ChainEvent;
    use ghostpool_client::{AccountProofRequest, PrivateWitnessProvider, WitnessProviderReport};
    use ghostpool_prover::LeafProver;
    use ghostpool_prover_backends::insecure::InsecureNativeProver;
    use ghostpool_statement::AccountProofWitness;

    use super::*;

    #[test]
    fn local_env_builds_many_users() {
        let env = LocalEnv::with_generated_users(ghostpool_primitives::DomainBinding::local(), 3)
            .unwrap();

        assert_eq!(env.users.len(), 3);
        assert_eq!(env.backend.snapshot().accounts.len(), 3);
    }

    #[test]
    fn generated_user_keys_support_paper_scale_indices() {
        let small = generated_user_signing_scalar(0).unwrap();
        let mut legacy_bytes = [0u8; 32];
        legacy_bytes[31] = 7;
        assert_eq!(
            small.ethereum_address(),
            ghostpool_crypto::SigningScalar::from_bytes(legacy_bytes)
                .unwrap()
                .ethereum_address()
        );

        let large = generated_user_signing_scalar(999).unwrap();
        assert_ne!(large.ethereum_address(), small.ethereum_address());
        let env = LocalEnv::with_generated_users(ghostpool_primitives::DomainBinding::local(), 300)
            .unwrap();
        assert_eq!(env.users.len(), 300);
        assert_eq!(env.backend.snapshot().accounts.len(), 300);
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
    async fn recorded_backend_replays_empty_nullifier_new_blocks() {
        let backend = backend::RecordedBackend::from_event_records(
            ghostpool_primitives::DomainBinding::local(),
            vec![recorded_event_record(100)],
        )
        .unwrap();
        assert!(backend.capabilities().chain_events);

        let mut events = backend.chain_event_source().unwrap();
        let event = events.next_event().await.unwrap().unwrap();
        let ChainEvent::NewBlock(block) = event else {
            panic!("expected recorded new-block event");
        };
        assert_eq!(block.block.number, 100);
        assert!(block.confirmed_nullifier_artifacts.is_empty());
        assert!(events.next_event().await.unwrap().is_none());
    }

    #[tokio::test]
    async fn recorded_backend_replays_confirmed_nullifier_new_blocks() {
        let domain = ghostpool_primitives::DomainBinding::local();
        let mut record = recorded_event_record(100);
        let artifact = recorded_confirmed_artifact(0x41);
        record.confirmed_nullifier_count = 1;
        record.confirmed_nullifiers = vec![artifact.nullifier_index];
        record.confirmed_artifacts = vec![artifact.clone()];
        let backend = backend::RecordedBackend::from_event_records(domain, vec![record]).unwrap();

        assert!(backend.capabilities().confirmed_nullifier_events);
        let mut events = backend.chain_event_source().unwrap();
        let event = events.next_event().await.unwrap().unwrap();
        let ChainEvent::NewBlock(block) = event else {
            panic!("expected recorded new-block event");
        };
        assert_eq!(block.block.number, 100);
        assert_eq!(block.confirmed_nullifier_artifacts, vec![artifact]);
    }

    #[tokio::test]
    async fn recorded_backend_replays_reorg_events_with_confirmed_artifacts() {
        let domain = ghostpool_primitives::DomainBinding::local();
        let removed_artifact = recorded_confirmed_artifact(0x51);
        let added_artifact = recorded_confirmed_artifact(0x61);
        let removed = recorded_block_event_record(101, 0x11, 0x10, vec![removed_artifact.clone()]);
        let added = recorded_block_event_record(101, 0x21, 0x10, vec![added_artifact.clone()]);
        let record = ChainEventRecord {
            event_kind: "reorg".into(),
            source: "local-synthetic".into(),
            cursor: "event-reorg".into(),
            observed_at_unix_ms: 0,
            block_number: added.block_number,
            block_hash: added.block_hash,
            parent_hash: added.parent_hash,
            state_root: added.state_root,
            timestamp: added.timestamp,
            base_fee_per_gas: added.base_fee_per_gas,
            confirmed_nullifier_count: 1,
            confirmed_nullifiers: vec![added_artifact.nullifier_index],
            confirmed_artifacts: vec![added_artifact.clone()],
            reorg_split_block: Some(100),
            reorg_removed: vec![removed],
            reorg_added: vec![added],
        };
        let backend = backend::RecordedBackend::from_event_records(domain, vec![record]).unwrap();

        let mut events = backend.chain_event_source().unwrap();
        let event = events.next_event().await.unwrap().unwrap();
        let ChainEvent::Reorg(reorg) = event else {
            panic!("expected recorded reorg event");
        };
        assert_eq!(reorg.split_block, 100);
        assert_eq!(
            reorg.removed[0].confirmed_nullifier_artifacts,
            vec![removed_artifact]
        );
        assert_eq!(
            reorg.added[0].confirmed_nullifier_artifacts,
            vec![added_artifact]
        );
    }

    #[tokio::test]
    async fn recorded_backend_replays_account_state_records_by_anchor() {
        let address = address!("1111111111111111111111111111111111111111");
        let event = recorded_event_record(100);
        let child_hash = event.block_hash;
        let parent_hash = event.parent_hash;
        let state_root = event.state_root;
        let backend = backend::RecordedBackend::from_lifecycle_records(
            ghostpool_primitives::DomainBinding::local(),
            LifecycleRecords {
                events: vec![event],
                account_state: vec![AccountStateRecord {
                    privacy_class: "restricted-diagnostic".into(),
                    block_number: 100,
                    address,
                    previous_nonce: 7,
                    next_nonce: 8,
                    previous_balance: U256::from(1_000_000u64),
                    next_balance: U256::from(999_000u64),
                    projection_mode: "nonce-only".into(),
                    reason: "included-candidate".into(),
                }],
                ..LifecycleRecords::default()
            },
        )
        .unwrap();

        assert!(!backend.capabilities().exact_block_witnesses);
        let child = backend
            .account_state_at_anchor(
                address,
                ghostpool_primitives::ChainAnchor::new(child_hash, 100, state_root, U256::ZERO),
            )
            .await
            .unwrap();
        assert_eq!(child.nonce, 8);
        assert_eq!(child.balance, U256::from(999_000u64));

        let parent = backend
            .account_state_at_anchor(
                address,
                ghostpool_primitives::ChainAnchor::new(parent_hash, 99, B256::ZERO, U256::ZERO),
            )
            .await
            .unwrap();
        assert_eq!(parent.nonce, 7);
        assert_eq!(parent.balance, U256::from(1_000_000u64));
    }

    #[tokio::test]
    async fn recorded_backend_serves_replay_input_witnesses_by_exact_anchor() {
        let domain = ghostpool_primitives::DomainBinding::local();
        let address = address!("3333333333333333333333333333333333333333");
        let anchor = ghostpool_primitives::ChainAnchor::new(
            B256::from([0x44; 32]),
            42,
            B256::from([0x55; 32]),
            U256::ZERO,
        );
        let request = AccountProofRequest {
            chain_id: domain.chain_id,
            address,
            anchor,
        };
        let witness = AccountProofWitness {
            account_rlp: Some(vec![0x80]),
            proof_nodes: vec![Bytes::from_static(b"proof")],
        };
        let report = WitnessProviderReport::local_synthetic(&request);
        let record = ReplayInputRecord::from_account_proof(
            "user-0",
            "generated-eip1559",
            address,
            7,
            anchor,
            &[1, 2, 3],
            witness.clone(),
            report.clone(),
            ReplayEnvelopeExpectation {
                nullifier: ghostpool_primitives::NullifierIndex::from_raw(B256::repeat_byte(0x66)),
                tx_commit: ghostpool_primitives::TxCommit::from_raw(B256::repeat_byte(0x67)),
                payload_commitment: ghostpool_primitives::PayloadCommitment::from_raw(
                    B256::repeat_byte(0x68),
                ),
                ciphertext_commitment: ghostpool_primitives::CiphertextCommitment::from_raw(
                    B256::repeat_byte(0x69),
                ),
                ciphertext_len: 32,
                ciphertext_hash: B256::repeat_byte(0x70),
                encryption_label: "test".into(),
                encryption_randomness: "deterministic-local-fixed-rng".into(),
                encryption_epoch: "harness-local-epoch-1".into(),
                encryption_seed: 7,
            },
        );

        let backend = backend::RecordedBackend::from_replay_inputs(domain, vec![record]).unwrap();

        assert!(backend.exact_witnesses());
        assert!(backend.capabilities().exact_block_witnesses);
        let response = backend
            .witness_provider()
            .account_proof(&request)
            .await
            .unwrap();
        assert_eq!(response.witness, witness);
        assert_eq!(response.report, report);
    }

    #[tokio::test]
    async fn recorded_backend_loads_events_and_account_state_from_bundle_dir() {
        let dir = tempfile::tempdir().unwrap();
        let evidence_dir = dir.path().join("evidence");
        std::fs::create_dir_all(&evidence_dir).unwrap();
        let address = address!("2222222222222222222222222222222222222222");
        let event = recorded_event_record(101);
        let child_hash = event.block_hash;
        let state_root = event.state_root;
        let account_state = AccountStateRecord {
            privacy_class: "restricted-diagnostic".into(),
            block_number: 101,
            address,
            previous_nonce: 2,
            next_nonce: 3,
            previous_balance: U256::from(5_000u64),
            next_balance: U256::from(4_000u64),
            projection_mode: "nonce-only".into(),
            reason: "included-candidate".into(),
        };
        std::fs::write(
            evidence_dir.join("events.jsonl"),
            format!("{}\n", serde_json::to_string(&event).unwrap()),
        )
        .unwrap();
        std::fs::write(
            evidence_dir.join("account_state.jsonl"),
            format!("{}\n", serde_json::to_string(&account_state).unwrap()),
        )
        .unwrap();

        let backend = backend::RecordedBackend::from_bundle_dir(
            ghostpool_primitives::DomainBinding::local(),
            dir.path(),
        )
        .unwrap();
        let state = backend
            .account_state_at_anchor(
                address,
                ghostpool_primitives::ChainAnchor::new(child_hash, 101, state_root, U256::ZERO),
            )
            .await
            .unwrap();

        assert_eq!(state.nonce, 3);
        assert_eq!(state.balance, U256::from(4_000u64));
    }

    #[test]
    fn recorded_backend_rejects_partial_nullifier_event_summaries() {
        let mut record = recorded_event_record(100);
        record.confirmed_nullifier_count = 1;

        let Err(err) = backend::RecordedBackend::from_event_records(
            ghostpool_primitives::DomainBinding::local(),
            vec![record],
        ) else {
            panic!("expected recorded backend construction to fail");
        };

        assert!(
            err.to_string()
                .contains("confirmed_nullifier_count 1 does not match full artifact count 0")
        );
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
            run_id: "test-local-stream".into(),
            scenario: "local-stream".into(),
            profile: "evidence".into(),
            artifact_mode: "full".into(),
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
                arrival_model: None,
                arrival_rate_tps: None,
                workload_mix: None,
                verify_workers: None,
                max_pool_size: None,
            }),
            chain_backend: backend.label().into(),
            chain_backend_kind: backend.kind(),
            backend_capabilities: backend.capabilities(),
            event_source: "local-synthetic".into(),
            tx_source: "generated".into(),
            prover_mode: "fixture".into(),
            verifier_mode: "fixture".into(),
            proof_backend: prover.label().into(),
            calibration_model: None,
            calibration_source: None,
            proof_corpus_hash: None,
            proof_corpus_manifest_hash: None,
            proof_corpus_size: None,
            proof_corpus_sampling: None,
            proof_corpus_binding: None,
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
            .run(&mut runtime, Workload::new(WorkloadKind::StreamDuration, 2))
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
        assert_eq!(records.replay_inputs.len(), 2);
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
            "manifest.json",
            "summary.json",
            "claims.json",
            "validation.json",
            "metrics/metrics.jsonl",
            "metrics/metrics.csv",
            "plots/counts.csv",
            "plots/pool-timeseries.csv",
            "plots/throughput.csv",
            "plots/queue-timeseries.csv",
            "plots/throughput-windows.csv",
            "plots/latency-summary.csv",
            "plots/stage-latency-histogram.csv",
            "plots/resource-summary.csv",
            "plots/rejection-reasons.csv",
            "schemas/manifest.schema.json",
            "schemas/claims.schema.json",
            "schemas/metrics.schema.json",
            "schemas/steps.schema.json",
            "schemas/users.schema.json",
            "schemas/workload-events.schema.json",
            "schemas/pool-metrics.schema.json",
            "schemas/replay-inputs.schema.json",
            "schemas/opened-payload-diagnostics.schema.json",
            "schemas/plot-pool-timeseries.schema.json",
            "schemas/plot-throughput.schema.json",
            "schemas/plot-queue-timeseries.schema.json",
            "schemas/plot-throughput-windows.schema.json",
            "schemas/plot-latency-summary.schema.json",
            "schemas/plot-stage-latency-histogram.schema.json",
            "schemas/plot-resource-summary.schema.json",
            "schemas/plot-rejection-reasons.schema.json",
            "steps.jsonl",
            "evidence/users.jsonl",
            "evidence/events.jsonl",
            "evidence/blocks.jsonl",
            "evidence/scheduler.jsonl",
            "evidence/txs.jsonl",
            "evidence/witnesses.jsonl",
            "evidence/replay_inputs.jsonl",
            "evidence/inclusions.jsonl",
            "evidence/projection_links.jsonl",
            "evidence/account_state.jsonl",
            "evidence/pool_metrics.jsonl",
            "evidence/filtering.jsonl",
            "evidence/inclusion_candidates.jsonl",
        ] {
            let path = dir.path().join(relative);
            assert!(
                std::fs::metadata(&path).unwrap().len() > 0,
                "{relative} should contain lifecycle records"
            );
        }
        for relative in [
            "evidence/workload_events.jsonl",
            "evidence/openings.jsonl",
            "evidence/errors.jsonl",
            "evidence/opened_payload_diagnostics.jsonl",
        ] {
            let path = dir.path().join(relative);
            assert!(std::fs::metadata(&path).is_ok(), "{relative} should exist");
        }
        let validation: ValidationReport = serde_json::from_str(
            &std::fs::read_to_string(dir.path().join("validation.json")).unwrap(),
        )
        .unwrap();
        assert!(
            validation.paper_usable,
            "validation failed: {validation:#?}"
        );
        assert_eq!(validation.status, "pass");
        for relative in [
            "steps.jsonl",
            "evidence/users.jsonl",
            "evidence/workload_events.jsonl",
            "evidence/pool_metrics.jsonl",
            "evidence/replay_inputs.jsonl",
            "plots/pool-timeseries.csv",
            "plots/throughput.csv",
            "plots/queue-timeseries.csv",
            "plots/throughput-windows.csv",
            "plots/latency-summary.csv",
            "plots/stage-latency-histogram.csv",
            "plots/resource-summary.csv",
            "plots/rejection-reasons.csv",
            "evidence/opened_payload_diagnostics.jsonl",
        ] {
            let file = validation
                .files
                .iter()
                .find(|file| file.path == relative)
                .unwrap_or_else(|| panic!("validation should include {relative}"));
            assert_eq!(file.status, ValidationStatus::Pass);
        }
        let replay_inputs =
            std::fs::read_to_string(dir.path().join("evidence/replay_inputs.jsonl")).unwrap();
        assert!(replay_inputs.contains("\"signed_tx\""));
        assert!(replay_inputs.contains("\"account_proof\""));
        assert_builder_safe_file(dir.path().join("evidence/inclusion_candidates.jsonl"));
        assert_builder_safe_file(dir.path().join("evidence/inclusions.jsonl"));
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

    fn recorded_event_record(block_number: u64) -> ChainEventRecord {
        ChainEventRecord {
            event_kind: "new-block".into(),
            source: "local-synthetic".into(),
            cursor: format!("event-{block_number}"),
            observed_at_unix_ms: 0,
            block_number,
            block_hash: B256::from([1u8; 32]),
            parent_hash: B256::from([2u8; 32]),
            state_root: B256::from([3u8; 32]),
            timestamp: block_number,
            base_fee_per_gas: U256::ZERO,
            confirmed_nullifier_count: 0,
            confirmed_nullifiers: Vec::new(),
            confirmed_artifacts: Vec::new(),
            reorg_split_block: None,
            reorg_removed: Vec::new(),
            reorg_added: Vec::new(),
        }
    }

    fn recorded_block_event_record(
        block_number: u64,
        hash_byte: u8,
        parent_byte: u8,
        confirmed_artifacts: Vec<ghostpool_primitives::ConfirmedNullifierArtifact>,
    ) -> RecordedBlockEventRecord {
        RecordedBlockEventRecord {
            block_number,
            block_hash: B256::repeat_byte(hash_byte),
            parent_hash: B256::repeat_byte(parent_byte),
            state_root: B256::repeat_byte(hash_byte.wrapping_add(1)),
            timestamp: block_number,
            base_fee_per_gas: U256::from(1),
            confirmed_nullifier_count: confirmed_artifacts.len(),
            confirmed_nullifiers: confirmed_artifacts
                .iter()
                .map(|artifact| artifact.nullifier_index)
                .collect(),
            confirmed_artifacts,
        }
    }

    fn recorded_confirmed_artifact(byte: u8) -> ghostpool_primitives::ConfirmedNullifierArtifact {
        let domain = ghostpool_primitives::DomainBinding::local();
        ghostpool_primitives::ConfirmedNullifierArtifact::encrypted_envelope(
            &domain,
            ghostpool_primitives::CommitmentSuiteId::default(),
            ghostpool_primitives::NullifierH2cSuiteId::default(),
            ghostpool_primitives::NullifierIndex::from_raw(B256::repeat_byte(byte)),
            Some(B256::repeat_byte(byte.wrapping_add(1))),
            Some(ghostpool_primitives::TxCommit::from_raw(B256::repeat_byte(
                byte.wrapping_add(2),
            ))),
        )
    }
}
