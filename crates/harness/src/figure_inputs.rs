use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use serde::Serialize;

use crate::csv;
use crate::dataset;
use crate::error::{HarnessError, HarnessResult, io_error};
use crate::metrics::{self, MetricRow};
use crate::runtime::trace;

const BANDWIDTH_METRICS: &[(&str, &str)] = &[
    ("ciphertext_bytes", "ciphertext"),
    ("public_input_bytes", "public-input"),
    ("proof_bytes", "proof"),
    ("baseline_signed_tx_bytes", "baseline-signed-tx"),
    (
        "builder_visible_candidate_bytes",
        "builder-visible-candidate",
    ),
    ("confirmed_nullifier_artifact_bytes", "confirmed-nullifier"),
    ("envelope_bytes", "envelope"),
];

const PROOF_COST_METRICS: &[&str] = &[
    "proof_sample_count",
    "prove_warmup_samples",
    "prove_elapsed_ms",
    "proof_bytes",
    "public_input_bytes",
    "prove_time_per_sample_ms",
    "prove_p50_ms",
    "prove_p90_ms",
    "prove_p95_ms",
    "prove_p99_ms",
    "prove_max_ms",
    "unique_proof_count",
    "proof_invocation_count",
];

const VERIFIER_THROUGHPUT_METRICS: &[&str] = &[
    "verify_sample_count",
    "verify_elapsed_ms",
    "verify_wall_ms_per_invocation",
    "verifier_throughput_per_sec",
    "verify_p50_ms",
    "verify_p90_ms",
    "verify_p95_ms",
    "verify_p99_ms",
    "verify_max_ms",
    "unique_proof_count",
    "verifier_invocation_count",
];

const MEMPOOL_VERIFY_STRESS_METRICS: &[&str] = &[
    "submitted_count",
    "admitted_count",
    "rejected_count",
    "verified_pool_size",
    "verify_invocation_count",
    "unique_proof_count",
    "drain_time_ms",
    "admission_throughput_per_sec",
    "verified_throughput_per_sec",
    "submit_latency_p50_ms",
    "submit_latency_p95_ms",
    "submit_latency_p99_ms",
    "verify_latency_p50_ms",
    "verify_latency_p95_ms",
    "verify_latency_p99_ms",
    "max_inflight_submissions",
];

const ADMISSION_LOAD_METRICS: &[&str] = &[
    "submitted_count",
    "admitted_count",
    "included_count",
    "throughput_per_block",
    "avg_backlog",
    "max_backlog",
    "final_pool_size",
    "inclusion_delay_p95_blocks",
];

const INVALID_WORKLOAD_METRICS: &[&str] = &[
    "submitted_count",
    "valid_count",
    "rejected_count",
    "rejection_count",
    "pre_proof_rejection_count",
    "post_proof_rejection_count",
    "valid_latency_under_attack_blocks",
    "valid_admission_wall_us_p95",
    "replacement_observed_count",
    "avoided_verifier_work",
    "builder_visible_candidate_pollution",
];

const NULLIFIER_CONFLICT_METRICS: &[&str] = &[
    "nullifier_attempt_count",
    "nullifier_admitted_count",
    "nullifier_conflict_rejection_count",
    // Shared-namespace observations are emitted for EVERY duplicate-slot
    // run (encrypted-only runs reduce to paths_observed = 1.0), so they are
    // safe to require here.
    "namespace_paths_observed",
    "plaintext_confirmed_count",
    "encrypted_pending_removed_by_plaintext_count",
    // DLEQ certificate costs exist only for runs that consume slots through
    // the plaintext path, so they are exported but NOT required (see
    // NULLIFIER_CONFLICT_REQUIRED_METRICS).
    "dleq_certificate_count",
    "dleq_prove_mean_us",
    "dleq_prove_p50_us",
    "dleq_prove_max_us",
    "dleq_verify_mean_us",
    "dleq_verify_p50_us",
    "dleq_verify_max_us",
];

const NULLIFIER_CONFLICT_REQUIRED_METRICS: &[&str] = &[
    "nullifier_attempt_count",
    "nullifier_admitted_count",
    "nullifier_conflict_rejection_count",
    "namespace_paths_observed",
    "plaintext_confirmed_count",
    "encrypted_pending_removed_by_plaintext_count",
];

const RETENTION_REORG_METRICS: &[&str] = &[
    "confirmed_store_retained",
    "confirmed_store_pruned",
    "confirmed_store_rolled_back",
    "verified_pool_evicted_count",
    "final_pool_size",
];

/// Every §10.3 state count is REQUIRED: a missing count means the run failed
/// to demonstrate the opening state machine.
const OPENING_LIFECYCLE_REQUIRED_METRICS: &[&str] = &[
    "opened_valid_count",
    "opened_invalid_ciphertext_count",
    "opened_invalid_payload_commitment_count",
    "expired_unopened_count",
    "admitted_pre_decryption_count",
];

const OPENING_LIFECYCLE_METRICS: &[&str] = &[
    "opened_valid_count",
    "opened_invalid_ciphertext_count",
    "opened_invalid_payload_commitment_count",
    "expired_unopened_count",
    "admitted_pre_decryption_count",
    "evicted_count",
    "opening_wall_us_p95",
    "opening_wall_us_sample_count",
];

#[derive(Debug, Serialize)]
struct FigureInputsManifest {
    outputs: Vec<String>,
}

pub fn write_figure_inputs(run_root: &Path, figure_root: &Path) -> HarnessResult<()> {
    let rows = metrics::read_metrics_csv(&run_root.join("metrics.csv"))?;
    let mut outputs = Vec::new();

    clear_known_outputs(figure_root)?;

    if has_family(&rows, "bandwidth-overhead") {
        write_bandwidth_inputs(&rows, figure_root)?;
        outputs.push("bandwidth-overhead.csv".to_owned());
    }

    if has_family(&rows, "proof-cost") {
        write_metric_family_inputs(
            &rows,
            figure_root,
            "proof-cost.csv",
            "proof-cost",
            PROOF_COST_METRICS,
            &[],
            &[
                "input_backend",
                "input_proof_mode",
                "input_evidence_kind",
                "input_set",
            ],
        )?;
        outputs.push("proof-cost.csv".to_owned());
        // Per-sample prove times for the proving-cost CDF, sourced from the
        // recorded trace rather than the aggregated metrics. Reading the trace
        // here means existing run directories can produce the CDF without
        // re-proving. Absence of a trace (metrics-only inputs) is not an error.
        if write_proof_cost_samples(run_root, figure_root)? {
            outputs.push("proof-cost-samples.csv".to_owned());
        }
    }

    if has_family(&rows, "verifier-throughput") {
        write_metric_family_inputs(
            &rows,
            figure_root,
            "verifier-throughput.csv",
            "verifier-throughput",
            VERIFIER_THROUGHPUT_METRICS,
            &[],
            &[
                "input_backend",
                "input_proof_mode",
                "input_evidence_kind",
                "input_set",
                "input_workers",
            ],
        )?;
        outputs.push("verifier-throughput.csv".to_owned());
    }

    if has_family(&rows, "mempool-verify-stress") {
        write_metric_family_inputs(
            &rows,
            figure_root,
            "mempool-verify-stress.csv",
            "mempool-verify-stress",
            MEMPOOL_VERIFY_STRESS_METRICS,
            MEMPOOL_VERIFY_STRESS_METRICS,
            &[
                "input_backend",
                "input_proof_mode",
                "input_evidence_kind",
                "input_set",
                "stress_mode",
                "stress_tx_count",
                "stress_submit_window_ms",
                "input_workers",
            ],
        )?;
        outputs.push("mempool-verify-stress.csv".to_owned());
    }

    if has_family(&rows, "admission-load") {
        write_metric_family_inputs(
            &rows,
            figure_root,
            "admission-load.csv",
            "admission-load",
            ADMISSION_LOAD_METRICS,
            ADMISSION_LOAD_METRICS,
            &[
                "input_backend",
                "input_proof_mode",
                "input_evidence_kind",
                "input_set",
                "input_workers",
                "workload_arrival_rate",
                "workload_pool_size",
                "workload_builder_capacity",
            ],
        )?;
        outputs.push("admission-load.csv".to_owned());
    }

    if has_family(&rows, "invalid-workload") {
        write_metric_family_inputs(
            &rows,
            figure_root,
            "invalid-workload.csv",
            "invalid-workload",
            INVALID_WORKLOAD_METRICS,
            INVALID_WORKLOAD_METRICS,
            &[
                "input_backend",
                "input_proof_mode",
                "input_evidence_kind",
                "input_set",
                "rejection_class",
                "workload_invalid_fraction",
                "workload_total_transactions",
            ],
        )?;
        outputs.push("invalid-workload.csv".to_owned());
    }

    if has_family(&rows, "nullifier-conflict") {
        write_metric_family_inputs(
            &rows,
            figure_root,
            "nullifier-conflict.csv",
            "nullifier-conflict",
            NULLIFIER_CONFLICT_METRICS,
            NULLIFIER_CONFLICT_REQUIRED_METRICS,
            &[
                "input_backend",
                "input_proof_mode",
                "input_evidence_kind",
                "input_set",
                "plaintext_compatible",
            ],
        )?;
        outputs.push("nullifier-conflict.csv".to_owned());
    }

    if has_family(&rows, "retention-reorg") {
        write_metric_family_inputs(
            &rows,
            figure_root,
            "retention-reorg.csv",
            "retention-reorg",
            RETENTION_REORG_METRICS,
            RETENTION_REORG_METRICS,
            &[
                "input_backend",
                "input_proof_mode",
                "input_evidence_kind",
                "input_set",
            ],
        )?;
        outputs.push("retention-reorg.csv".to_owned());
    }

    if has_family(&rows, "opening-lifecycle") {
        write_metric_family_inputs(
            &rows,
            figure_root,
            "opening-lifecycle.csv",
            "opening-lifecycle",
            OPENING_LIFECYCLE_METRICS,
            OPENING_LIFECYCLE_REQUIRED_METRICS,
            &[
                "input_backend",
                "input_proof_mode",
                "input_evidence_kind",
                "input_set",
                "opening_adapter_tiers",
            ],
        )?;
        outputs.push("opening-lifecycle.csv".to_owned());
    }

    if outputs.is_empty() {
        return Err(HarnessError::InvalidMetric(
            "no supported figure input metrics found".into(),
        ));
    }

    dataset::write_json_pretty(
        &figure_root.join("figure-inputs.json"),
        &FigureInputsManifest { outputs },
    )
}

/// Export one row per proved sample from the recorded trace so the proving
/// cost can be rendered as a CDF, not only as aggregate percentiles.
///
/// Returns `Ok(false)` when the run root has no `trace.jsonl` (metrics-only
/// inputs), which is not an error. Samples are emitted in trace order, so the
/// row index matches the runtime's sample order (index 0 is the warmup sample
/// that `proof-cost` aggregates exclude).
fn write_proof_cost_samples(run_root: &Path, figure_root: &Path) -> HarnessResult<bool> {
    let trace_path = run_root.join("trace.jsonl");
    if !trace_path.exists() {
        return Ok(false);
    }

    let header = [
        "run_id",
        "sample_index",
        "input_proof_mode",
        "prove_elapsed_ms",
        "proof_bytes",
    ];
    let mut output = csv::record(&header.map(str::to_owned));
    output.push('\n');
    let mut sample_index: BTreeMap<String, u64> = BTreeMap::new();
    let mut wrote_any = false;
    for event in trace::read_jsonl(&trace_path)? {
        if event.kind != "input_prepared" {
            continue;
        }
        let Some(prove_elapsed_ms) = event.fields.get("prove_elapsed_ms") else {
            continue;
        };
        let index = sample_index.entry(event.run_id.clone()).or_insert(0);
        let fields = [
            event.run_id.clone(),
            index.to_string(),
            event.fields.get("proof_mode").cloned().unwrap_or_default(),
            prove_elapsed_ms.clone(),
            event.fields.get("proof_bytes").cloned().unwrap_or_default(),
        ];
        *index += 1;
        output.push_str(&csv::record(&fields));
        output.push('\n');
        wrote_any = true;
    }
    if !wrote_any {
        return Ok(false);
    }
    dataset::write_text(&figure_root.join("proof-cost-samples.csv"), &output)?;
    Ok(true)
}

fn clear_known_outputs(figure_root: &Path) -> HarnessResult<()> {
    for file_name in [
        "bandwidth-overhead.csv",
        "proof-cost.csv",
        "proof-cost-samples.csv",
        "verifier-throughput.csv",
        "mempool-verify-stress.csv",
        "admission-load.csv",
        "invalid-workload.csv",
        "nullifier-conflict.csv",
        "retention-reorg.csv",
        "opening-lifecycle.csv",
        "bandwidth-overhead.svg",
        "figure-inputs.json",
    ] {
        let path = figure_root.join(file_name);
        match fs::remove_file(&path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(io_error(path, error)),
        }
    }
    Ok(())
}

fn write_bandwidth_inputs(rows: &[MetricRow], figure_root: &Path) -> HarnessResult<()> {
    let selected = rows
        .iter()
        .filter(|row| {
            row.dimensions.get("metric_family").map(String::as_str) == Some("bandwidth-overhead")
        })
        .filter(|row| bandwidth_component(&row.metric).is_some() && row.unit == "bytes")
        .collect::<Vec<_>>();

    let header = [
        "run_id",
        "input_backend",
        "input_proof_mode",
        "input_evidence_kind",
        "input_set",
        "bandwidth_source",
        "component",
        "value",
        "unit",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect::<Vec<_>>();
    let mut output = csv::record(&header);
    output.push('\n');
    for row in selected {
        let component = bandwidth_component(&row.metric).expect("component already filtered");
        output.push_str(&csv::record(&[
            row.run_id.clone(),
            row.dimensions
                .get("input_backend")
                .cloned()
                .unwrap_or_default(),
            row.dimensions
                .get("input_proof_mode")
                .cloned()
                .unwrap_or_default(),
            row.dimensions
                .get("input_evidence_kind")
                .cloned()
                .unwrap_or_default(),
            row.dimensions.get("input_set").cloned().unwrap_or_default(),
            row.dimensions
                .get("bandwidth_source")
                .cloned()
                .unwrap_or_default(),
            component.to_owned(),
            row.value.to_string(),
            row.unit.clone(),
        ]));
        output.push('\n');
    }

    dataset::write_text(&figure_root.join("bandwidth-overhead.csv"), &output)
}

fn write_metric_family_inputs(
    rows: &[MetricRow],
    figure_root: &Path,
    file_name: &str,
    family: &str,
    metrics: &[&str],
    required_metrics: &[&str],
    preferred_dimensions: &[&str],
) -> HarnessResult<()> {
    let metric_set = metrics.iter().copied().collect::<BTreeSet<_>>();
    let selected = rows
        .iter()
        .filter(|row| row.dimensions.get("metric_family").map(String::as_str) == Some(family))
        .filter(|row| metric_set.contains(row.metric.as_str()))
        .collect::<Vec<_>>();
    if selected.is_empty() {
        return Err(HarnessError::InvalidMetric(format!(
            "{family} has no supported metrics for {file_name}"
        )));
    }

    let dimensions = selected
        .iter()
        .flat_map(|row| row.dimensions.keys().cloned())
        .filter(|dimension| figure_dimension(dimension))
        .collect::<BTreeSet<_>>();
    let ordered_dimensions = ordered_dimensions(dimensions, preferred_dimensions);

    let mut grouped: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    for row in selected {
        let group_key = group_key(row, &ordered_dimensions);
        let group = grouped.entry(group_key).or_insert_with(|| {
            let mut fields = BTreeMap::new();
            fields.insert("run_id".to_owned(), row.run_id.clone());
            for dimension in &ordered_dimensions {
                fields.insert(
                    dimension.clone(),
                    row.dimensions.get(dimension).cloned().unwrap_or_default(),
                );
            }
            fields
        });
        group.insert(row.metric.clone(), row.value.to_string());
    }
    validate_required_metrics(family, file_name, &grouped, required_metrics)?;

    let mut header = vec!["run_id".to_owned()];
    header.extend(ordered_dimensions.iter().cloned());
    header.extend(metrics.iter().map(|metric| metric.to_string()));

    let mut output = csv::record(&header);
    output.push('\n');
    for group in grouped.values() {
        let fields = header
            .iter()
            .map(|column| group.get(column).cloned().unwrap_or_default())
            .collect::<Vec<_>>();
        output.push_str(&csv::record(&fields));
        output.push('\n');
    }

    dataset::write_text(&figure_root.join(file_name), &output)
}

fn validate_required_metrics(
    family: &str,
    file_name: &str,
    grouped: &BTreeMap<String, BTreeMap<String, String>>,
    required_metrics: &[&str],
) -> HarnessResult<()> {
    if required_metrics.is_empty() {
        return Ok(());
    }

    for group in grouped.values() {
        let missing = required_metrics
            .iter()
            .filter(|metric| !group.contains_key(**metric))
            .copied()
            .collect::<Vec<_>>();
        if !missing.is_empty() {
            let run_id = group
                .get("run_id")
                .map(String::as_str)
                .unwrap_or("<unknown>");
            return Err(HarnessError::InvalidMetric(format!(
                "{family} figure input {file_name} is missing {} for {run_id}",
                missing.join(", ")
            )));
        }
    }

    Ok(())
}

fn has_family(rows: &[MetricRow], family: &str) -> bool {
    rows.iter()
        .any(|row| row.dimensions.get("metric_family").map(String::as_str) == Some(family))
}

fn figure_dimension(dimension: &str) -> bool {
    !matches!(
        dimension,
        "metric_family"
            | "path_workers"
            | "path_verifier_workers"
            | "proof_backend"
            | "input_manifest_hash"
            | "workload_include_plaintext_compatible"
            | "workload_input_set"
            | "workload_rejection_class"
            | "workload_samples"
            | "workload_mode_sweep"
            | "workload_tx_count_sweep"
            | "workload_submit_window_ms"
            | "verifier_worker_sweep"
    )
}

fn bandwidth_component(metric: &str) -> Option<&'static str> {
    BANDWIDTH_METRICS
        .iter()
        .find_map(|(name, label)| (*name == metric).then_some(*label))
}

fn ordered_dimensions(dimensions: BTreeSet<String>, preferred_dimensions: &[&str]) -> Vec<String> {
    let mut ordered = Vec::new();
    for preferred in preferred_dimensions {
        if dimensions.contains(*preferred) {
            ordered.push((*preferred).to_owned());
        }
    }
    for dimension in dimensions {
        if !ordered.contains(&dimension) {
            ordered.push(dimension);
        }
    }
    ordered
}

fn group_key(row: &MetricRow, dimensions: &[String]) -> String {
    let mut parts = vec![row.run_id.clone()];
    parts.extend(
        dimensions
            .iter()
            .map(|dimension| row.dimensions.get(dimension).cloned().unwrap_or_default()),
    );
    parts.join("\u{1f}")
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use crate::metrics;

    use super::*;

    #[test]
    fn proof_inputs_ignore_bandwidth_metrics_with_same_names() {
        let tempdir = tempfile::tempdir().unwrap();
        let run_root = tempdir.path().join("run");
        let figure_root = run_root.join("figures");
        let mut bandwidth_dimensions = BTreeMap::new();
        bandwidth_dimensions.insert("metric_family".into(), "bandwidth-overhead".into());
        let mut proof_dimensions = BTreeMap::new();
        proof_dimensions.insert("metric_family".into(), "proof-cost".into());
        proof_dimensions.insert("input_backend".into(), "sp1".into());
        proof_dimensions.insert("input_proof_mode".into(), "sp1-compressed".into());
        proof_dimensions.insert(
            "input_evidence_kind".into(),
            "local-synthetic-proof-corpus".into(),
        );
        proof_dimensions.insert("input_set".into(), "generated-proof-corpus".into());

        let rows = vec![
            metrics::metric_row(
                "mixed",
                "proof_bytes",
                999.0,
                "bytes",
                &bandwidth_dimensions,
            )
            .unwrap(),
            metrics::metric_row(
                "mixed",
                "proof_sample_count",
                10.0,
                "samples",
                &proof_dimensions,
            )
            .unwrap(),
            metrics::metric_row("mixed", "proof_bytes", 131072.0, "bytes", &proof_dimensions)
                .unwrap(),
            metrics::metric_row(
                "mixed",
                "public_input_bytes",
                96.0,
                "bytes",
                &proof_dimensions,
            )
            .unwrap(),
            metrics::metric_row(
                "mixed",
                "prove_elapsed_ms",
                12340.0,
                "ms",
                &proof_dimensions,
            )
            .unwrap(),
            metrics::metric_row(
                "mixed",
                "prove_time_per_sample_ms",
                1234.0,
                "ms",
                &proof_dimensions,
            )
            .unwrap(),
        ];
        metrics::write_metrics_csv(&run_root.join("metrics.csv"), &rows).unwrap();

        write_figure_inputs(&run_root, &figure_root).unwrap();
        let proof_csv = std::fs::read_to_string(figure_root.join("proof-cost.csv")).unwrap();

        assert!(proof_csv.contains("131072"));
        assert!(!proof_csv.contains("999"));
    }

    #[test]
    fn bandwidth_inputs_include_plain_signed_tx_baseline() {
        let tempdir = tempfile::tempdir().unwrap();
        let run_root = tempdir.path().join("run");
        let figure_root = run_root.join("figures");
        let mut dimensions = BTreeMap::new();
        dimensions.insert("metric_family".into(), "bandwidth-overhead".into());

        let rows = vec![
            metrics::metric_row("size", "envelope_bytes", 1_273_105.0, "bytes", &dimensions)
                .unwrap(),
            metrics::metric_row("size", "proof_bytes", 1_272_800.0, "bytes", &dimensions).unwrap(),
            metrics::metric_row(
                "size",
                "baseline_signed_tx_bytes",
                112.0,
                "bytes",
                &dimensions,
            )
            .unwrap(),
        ];
        metrics::write_metrics_csv(&run_root.join("metrics.csv"), &rows).unwrap();

        write_figure_inputs(&run_root, &figure_root).unwrap();
        let bandwidth_csv =
            std::fs::read_to_string(figure_root.join("bandwidth-overhead.csv")).unwrap();

        assert!(bandwidth_csv.contains("baseline-signed-tx"));
        assert!(bandwidth_csv.contains(",112,bytes"));
    }

    fn opening_dimensions() -> BTreeMap<String, String> {
        let mut dimensions = BTreeMap::new();
        dimensions.insert("metric_family".into(), "opening-lifecycle".into());
        dimensions.insert("input_backend".into(), "native".into());
        dimensions.insert("input_proof_mode".into(), "insecure-native".into());
        dimensions.insert(
            "input_evidence_kind".into(),
            "local-synthetic-runtime".into(),
        );
        dimensions.insert("input_set".into(), "generated-eip1559".into());
        dimensions.insert(
            "opening_adapter_tiers".into(),
            "secp256k1-ecies+abstract-no-binding".into(),
        );
        dimensions
    }

    #[test]
    fn opening_inputs_require_every_state_count() {
        let tempdir = tempfile::tempdir().unwrap();
        let run_root = tempdir.path().join("run");
        let figure_root = run_root.join("figures");
        let dimensions = opening_dimensions();
        let counts = [
            ("opened_valid_count", 2.0),
            ("opened_invalid_ciphertext_count", 2.0),
            ("opened_invalid_payload_commitment_count", 2.0),
            ("expired_unopened_count", 2.0),
            ("admitted_pre_decryption_count", 2.0),
        ];
        let rows = counts
            .iter()
            .map(|(metric, value)| {
                metrics::metric_row("opening", metric, *value, "tx", &dimensions).unwrap()
            })
            .collect::<Vec<_>>();
        metrics::write_metrics_csv(&run_root.join("metrics.csv"), &rows).unwrap();

        write_figure_inputs(&run_root, &figure_root).unwrap();
        let opening_csv =
            std::fs::read_to_string(figure_root.join("opening-lifecycle.csv")).unwrap();
        assert!(opening_csv.contains("opened_invalid_payload_commitment_count"));
        assert!(opening_csv.contains("secp256k1-ecies+abstract-no-binding"));

        // Dropping one required state count must fail the figure input.
        let partial = rows[1..].to_vec();
        metrics::write_metrics_csv(&run_root.join("metrics.csv"), &partial).unwrap();
        let error = write_figure_inputs(&run_root, &figure_root)
            .expect_err("missing state count must error");
        assert!(
            error.to_string().contains("opened_valid_count"),
            "unexpected error: {error}"
        );
    }
}
