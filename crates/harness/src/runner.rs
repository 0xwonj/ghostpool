use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::dataset;
use crate::error::{HarnessResult, io_error};
use crate::execution;
use crate::metrics::{self, MetricRow, Summary};
use crate::plan::{PlanFile, RunPlan};
use crate::report;
use crate::runtime::trace::{self, RuntimeTrace};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Manifest {
    pub command: String,
    pub git_commit: Option<String>,
    pub git_dirty: Option<bool>,
    pub host: String,
    pub config_path: String,
    pub plan_path: String,
    pub start_time_unix: u64,
    pub end_time_unix: u64,
    pub run_count: usize,
    pub environments: Vec<String>,
    pub workloads: Vec<String>,
    #[serde(default)]
    pub inputs: Vec<String>,
    #[serde(default)]
    pub execution_paths: Vec<String>,
    pub proof_kinds: Vec<String>,
    #[serde(default)]
    pub verifiers: Vec<String>,
    #[serde(default)]
    pub builders: Vec<String>,
    #[serde(default)]
    pub evidence_kinds: Vec<String>,
    #[serde(default)]
    pub input_sets: Vec<String>,
    pub measurements: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunOutput {
    pub plan: PlanFile,
    pub manifest: Manifest,
    pub summary: Summary,
}

pub fn execute_plan(
    plan: &PlanFile,
    plan_path: &Path,
    run_root: &Path,
    command: String,
) -> HarnessResult<()> {
    fs::create_dir_all(run_root).map_err(|source| io_error(run_root, source))?;

    let start_time = unix_now();
    let mut rows = Vec::new();
    let mut traces = Vec::new();
    for run in &plan.runs {
        let output = execute_run(run)?;
        rows.extend(output.metrics);
        if let Some(trace) = output.trace {
            traces.push(trace);
        }
    }
    let end_time = unix_now();
    let summary = metrics::summarize(&rows);

    let manifest = Manifest {
        command,
        git_commit: git_commit(),
        git_dirty: git_dirty(),
        host: host_summary(),
        config_path: plan.config_path.clone(),
        plan_path: plan_path.to_string_lossy().into_owned(),
        start_time_unix: start_time,
        end_time_unix: end_time,
        run_count: plan.runs.len(),
        environments: unique(plan.runs.iter().map(|run| run.environment.kind.clone())),
        workloads: unique(plan.runs.iter().map(|run| run.workload.kind.clone())),
        inputs: unique(plan.runs.iter().map(|run| run.input.kind.clone())),
        execution_paths: unique(plan.runs.iter().map(|run| run.path.kind.clone())),
        proof_kinds: unique(plan.runs.iter().map(|run| run.proof.kind.clone())),
        verifiers: unique(plan.runs.iter().map(|run| run.verifier.kind.clone())),
        builders: unique(plan.runs.iter().map(|run| run.builder.kind.clone())),
        evidence_kinds: unique_metric_dimension(&rows, "input_evidence_kind"),
        input_sets: unique_metric_dimension(&rows, "input_set"),
        measurements: unique(plan.runs.iter().flat_map(|run| {
            run.measurements
                .iter()
                .map(|measurement| measurement.kind.clone())
        })),
    };

    dataset::write_json_pretty(&run_root.join("run.json"), plan)?;
    dataset::write_json_pretty(&run_root.join("manifest.json"), &manifest)?;
    metrics::write_metrics_csv(&run_root.join("metrics.csv"), &rows)?;
    write_traces(run_root, &traces)?;
    dataset::write_json_pretty(&run_root.join("summary.json"), &summary)?;
    report::write_report(&summary, Some(&manifest), &run_root.join("report.md"))?;

    let output = RunOutput {
        plan: plan.clone(),
        manifest,
        summary,
    };
    dataset::write_json_pretty(&run_root.join("run-output.json"), &output)?;

    Ok(())
}

fn execute_run(run: &RunPlan) -> HarnessResult<execution::ExecutionOutput> {
    execution::execute(run)
}

fn write_traces(run_root: &Path, traces: &[RuntimeTrace]) -> HarnessResult<()> {
    if traces.is_empty() {
        return Ok(());
    }
    trace::write_jsonl(&run_root.join("trace.jsonl"), traces)?;
    trace::write_trace_table(&run_root.join("trace.csv"), traces)
}

fn unique(values: impl Iterator<Item = String>) -> Vec<String> {
    values.collect::<BTreeSet<_>>().into_iter().collect()
}

fn unique_metric_dimension(rows: &[MetricRow], dimension: &str) -> Vec<String> {
    unique(
        rows.iter()
            .filter_map(|row| row.dimensions.get(dimension).cloned()),
    )
}

fn git_commit() -> Option<String> {
    let output = Command::new("git")
        .args(["rev-parse", "--short", "HEAD"])
        .output()
        .ok()?;
    output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).trim().to_owned())
        .filter(|value| !value.is_empty())
}

fn git_dirty() -> Option<bool> {
    let output = Command::new("git")
        .args(["status", "--short"])
        .output()
        .ok()?;
    output
        .status
        .success()
        .then(|| !String::from_utf8_lossy(&output.stdout).trim().is_empty())
}

fn host_summary() -> String {
    // `HOSTNAME` is a shell variable that is usually not exported to child
    // processes, so read the kernel hostname and fall back to the env var.
    let hostname = fs::read_to_string("/proc/sys/kernel/hostname")
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
        .or_else(|| std::env::var("HOSTNAME").ok())
        .unwrap_or_else(|| "unknown-host".into());
    format!("{hostname}/{}", std::env::consts::ARCH)
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}
