//! Experiment matrix expansion and reproduction artifacts.

use std::{
    fs::{self, File},
    io::{BufWriter, Write},
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};

const RUN_MATRIX_SCHEMA: &str = include_str!("../schemas/run-matrix.schema.json");
const RUN_MATRIX_SCHEMA_PATH: &str = "planning-schemas/run-matrix.schema.json";

/// Experiment matrix configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExperimentOrchestratorConfig {
    /// Root experiment identifier.
    pub experiment_id: String,
    /// Scenario label.
    pub scenario: String,
    /// Root output directory.
    pub root_dir: PathBuf,
    /// Seeds to expand.
    pub seeds: Vec<u64>,
    /// Measured repetitions per seed.
    pub repetitions: usize,
    /// Warmup runs per seed.
    pub warmup_runs: usize,
    /// Current command line, including argv[0].
    pub base_args: Vec<String>,
    /// Whether rows should be placed under `runs/` and `warmups/`.
    pub nested: bool,
    /// Preserve `--dry-run` in row commands for matrix-only claim-gated plans.
    pub preserve_dry_run: bool,
}

impl ExperimentOrchestratorConfig {
    /// Validate the matrix config.
    pub fn validate(&self) -> Result<(), OrchestratorError> {
        if self.experiment_id.is_empty() {
            return Err(OrchestratorError::InvalidConfig(
                "experiment_id must not be empty".into(),
            ));
        }
        if self.scenario.is_empty() {
            return Err(OrchestratorError::InvalidConfig(
                "scenario must not be empty".into(),
            ));
        }
        if self.seeds.is_empty() {
            return Err(OrchestratorError::InvalidConfig(
                "at least one seed is required".into(),
            ));
        }
        if self.repetitions == 0 {
            return Err(OrchestratorError::InvalidConfig(
                "repetitions must be positive".into(),
            ));
        }
        Ok(())
    }
}

/// Expanded experiment plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExperimentPlan {
    /// Schema version.
    pub schema_version: u32,
    /// Root experiment identifier.
    pub experiment_id: String,
    /// Scenario label.
    pub scenario: String,
    /// Root output directory.
    pub root_dir: String,
    /// Seeds expanded by the matrix.
    pub seeds: Vec<u64>,
    /// Measured repetitions per seed.
    pub repetitions: usize,
    /// Warmup runs per seed.
    pub warmup_runs: usize,
    /// Expanded rows.
    pub rows: Vec<ExperimentMatrixRow>,
}

impl ExperimentPlan {
    /// Measured rows that should be included by aggregate discovery.
    pub fn measured_rows(&self) -> impl Iterator<Item = &ExperimentMatrixRow> {
        self.rows.iter().filter(|row| row.aggregate)
    }

    /// Warmup rows.
    pub fn warmup_rows(&self) -> impl Iterator<Item = &ExperimentMatrixRow> {
        self.rows.iter().filter(|row| row.warmup)
    }

    /// Whether the plan has one measured row and no warmups.
    pub fn is_single_measured_run(&self) -> bool {
        self.rows.len() == 1 && self.rows[0].aggregate
    }
}

/// One row in an experiment run matrix.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExperimentMatrixRow {
    /// Row index.
    pub index: usize,
    /// Run identifier.
    pub run_id: String,
    /// Scenario label.
    pub scenario: String,
    /// Seed for this row.
    pub seed: u64,
    /// Repetition index. Warmups use their warmup index here.
    pub repetition: usize,
    /// Whether this row is warmup-only.
    pub warmup: bool,
    /// Whether aggregate should include this row.
    pub aggregate: bool,
    /// Row output directory.
    pub out_dir: String,
    /// Reproduction command for this row.
    pub command: String,
}

/// Matrix expansion and artifact writer.
pub struct ExperimentOrchestrator {
    config: ExperimentOrchestratorConfig,
}

impl ExperimentOrchestrator {
    /// Create an orchestrator.
    pub fn new(config: ExperimentOrchestratorConfig) -> Result<Self, OrchestratorError> {
        config.validate()?;
        Ok(Self { config })
    }

    /// Expand the run matrix.
    pub fn expand(&self) -> ExperimentPlan {
        let mut rows = Vec::new();
        let mut index = 0usize;
        if !self.config.nested {
            rows.push(self.row(
                0,
                self.config.experiment_id.clone(),
                self.config.seeds[0],
                0,
                false,
                self.config.root_dir.display().to_string(),
            ));
            return ExperimentPlan {
                schema_version: 1,
                experiment_id: self.config.experiment_id.clone(),
                scenario: self.config.scenario.clone(),
                root_dir: self.config.root_dir.display().to_string(),
                seeds: self.config.seeds.clone(),
                repetitions: self.config.repetitions,
                warmup_runs: self.config.warmup_runs,
                rows,
            };
        }
        for seed in &self.config.seeds {
            for warmup_index in 0..self.config.warmup_runs {
                let run_id = format!(
                    "{}-seed-{}-warmup-{}",
                    self.config.experiment_id, seed, warmup_index
                );
                let out_dir = self
                    .config
                    .root_dir
                    .join("warmups")
                    .join(&run_id)
                    .display()
                    .to_string();
                rows.push(self.row(index, run_id, *seed, warmup_index, true, out_dir));
                index += 1;
            }
            for repetition in 0..self.config.repetitions {
                let run_id = format!(
                    "{}-seed-{}-rep-{}",
                    self.config.experiment_id, seed, repetition
                );
                let out_dir = self
                    .config
                    .root_dir
                    .join("runs")
                    .join(&run_id)
                    .display()
                    .to_string();
                rows.push(self.row(index, run_id, *seed, repetition, false, out_dir));
                index += 1;
            }
        }
        ExperimentPlan {
            schema_version: 1,
            experiment_id: self.config.experiment_id.clone(),
            scenario: self.config.scenario.clone(),
            root_dir: self.config.root_dir.display().to_string(),
            seeds: self.config.seeds.clone(),
            repetitions: self.config.repetitions,
            warmup_runs: self.config.warmup_runs,
            rows,
        }
    }

    fn row(
        &self,
        index: usize,
        run_id: String,
        seed: u64,
        repetition: usize,
        warmup: bool,
        out_dir: String,
    ) -> ExperimentMatrixRow {
        let command = row_command(
            &self.config.base_args,
            &run_id,
            seed,
            &out_dir,
            self.config.preserve_dry_run,
        );
        ExperimentMatrixRow {
            index,
            run_id,
            scenario: self.config.scenario.clone(),
            seed,
            repetition,
            warmup,
            aggregate: !warmup,
            out_dir,
            command,
        }
    }

    /// Write `experiment.toml`, `run-matrix.json`, and `reproduce.sh`.
    pub fn write_artifacts(&self, plan: &ExperimentPlan) -> Result<(), OrchestratorError> {
        fs::create_dir_all(&self.config.root_dir)?;
        write_experiment_toml(&self.config.root_dir.join("experiment.toml"), plan)?;
        write_json(&self.config.root_dir.join("run-matrix.json"), plan)?;
        write_planning_schema(
            &self.config.root_dir.join(RUN_MATRIX_SCHEMA_PATH),
            RUN_MATRIX_SCHEMA,
        )?;
        write_reproduce_sh(&self.config.root_dir.join("reproduce.sh"), plan)?;
        Ok(())
    }
}

/// Orchestrator error.
#[derive(Debug, thiserror::Error)]
pub enum OrchestratorError {
    /// Invalid matrix config.
    #[error("invalid experiment orchestrator config: {0}")]
    InvalidConfig(String),
    /// I/O failure.
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// Serialization failure.
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}

fn write_experiment_toml(path: &Path, plan: &ExperimentPlan) -> Result<(), OrchestratorError> {
    let mut file = BufWriter::new(File::create(path)?);
    writeln!(file, "schema_version = {}", plan.schema_version)?;
    writeln!(
        file,
        "experiment_id = \"{}\"",
        escape_toml(&plan.experiment_id)
    )?;
    writeln!(file, "scenario = \"{}\"", escape_toml(&plan.scenario))?;
    writeln!(file, "root_dir = \"{}\"", escape_toml(&plan.root_dir))?;
    writeln!(file, "seeds = [{}]", join_numbers(&plan.seeds))?;
    writeln!(file, "repetitions = {}", plan.repetitions)?;
    writeln!(file, "warmup_runs = {}", plan.warmup_runs)?;
    writeln!(
        file,
        "measured_run_count = {}",
        plan.measured_rows().count()
    )?;
    writeln!(file, "warmup_run_count = {}", plan.warmup_rows().count())?;
    Ok(())
}

fn write_reproduce_sh(path: &Path, plan: &ExperimentPlan) -> Result<(), OrchestratorError> {
    let mut file = BufWriter::new(File::create(path)?);
    file.write_all(b"#!/usr/bin/env bash\nset -euo pipefail\n")?;
    for row in &plan.rows {
        writeln!(file, "{}", row.command)?;
    }
    Ok(())
}

fn write_json(path: &Path, value: &impl Serialize) -> Result<(), OrchestratorError> {
    let file = File::create(path)?;
    serde_json::to_writer_pretty(file, value)?;
    Ok(())
}

fn write_planning_schema(path: &Path, schema: &str) -> Result<(), OrchestratorError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, schema)?;
    Ok(())
}

fn row_command(
    base_args: &[String],
    run_id: &str,
    seed: u64,
    out_dir: &str,
    preserve_dry_run: bool,
) -> String {
    let mut args = strip_matrix_managed_args(base_args, preserve_dry_run);
    args.push("--seed".into());
    args.push(seed.to_string());
    args.push("--run-id".into());
    args.push(run_id.into());
    args.push("--out".into());
    args.push(out_dir.into());
    args.into_iter()
        .map(|arg| shell_escape(&arg))
        .collect::<Vec<_>>()
        .join(" ")
}

fn strip_matrix_managed_args(args: &[String], preserve_dry_run: bool) -> Vec<String> {
    const MANAGED_VALUE_FLAGS: &[&str] = &[
        "--seed",
        "--run-id",
        "--out",
        "--seeds",
        "--repetitions",
        "--warmup-runs",
    ];
    const MANAGED_BOOL_FLAGS: &[&str] = &["--dry-run"];

    let mut stripped = Vec::new();
    let mut iter = args.iter().peekable();
    while let Some(arg) = iter.next() {
        if MANAGED_BOOL_FLAGS.contains(&arg.as_str())
            && !(preserve_dry_run && arg.as_str() == "--dry-run")
        {
            continue;
        }
        if MANAGED_VALUE_FLAGS.contains(&arg.as_str()) {
            iter.next();
            continue;
        }
        if MANAGED_VALUE_FLAGS
            .iter()
            .any(|flag| arg.starts_with(&format!("{flag}=")))
        {
            continue;
        }
        stripped.push(arg.clone());
    }
    stripped
}

fn shell_escape(value: &str) -> String {
    if value.bytes().all(|byte| {
        byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'/' | b':' | b'=')
    }) {
        value.to_owned()
    } else {
        format!("'{}'", value.replace('\'', "'\"'\"'"))
    }
}

fn escape_toml(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}

fn join_numbers(values: &[u64]) -> String {
    values
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

#[cfg(test)]
mod tests {
    use crate::artifact::validate_json_file_against_schema_text;

    use super::*;

    fn config() -> ExperimentOrchestratorConfig {
        ExperimentOrchestratorConfig {
            experiment_id: "exp".into(),
            scenario: "mempool-scale".into(),
            root_dir: PathBuf::from("target/eval/exp"),
            seeds: vec![3, 5],
            repetitions: 2,
            warmup_runs: 1,
            nested: true,
            preserve_dry_run: false,
            base_args: vec![
                "ghostpool-harness".into(),
                "run".into(),
                "mempool-scale".into(),
                "--pool-size".into(),
                "10".into(),
                "--dry-run".into(),
                "--seed".into(),
                "0".into(),
                "--out=target/eval/old".into(),
            ],
        }
    }

    #[test]
    fn orchestrator_expands_seed_repetition_and_warmup_rows() {
        let plan = ExperimentOrchestrator::new(config()).unwrap().expand();

        assert_eq!(plan.rows.len(), 6);
        assert_eq!(plan.warmup_rows().count(), 2);
        assert_eq!(plan.measured_rows().count(), 4);
        assert!(plan.rows[0].warmup);
        assert!(!plan.rows[1].warmup);
        assert!(plan.rows[1].out_dir.ends_with("runs/exp-seed-3-rep-0"));
    }

    #[test]
    fn row_commands_strip_matrix_flags_and_append_row_identity() {
        let plan = ExperimentOrchestrator::new(config()).unwrap().expand();
        let command = &plan.rows[1].command;

        assert!(!command.contains("--dry-run"));
        assert!(!command.contains("target/eval/old"));
        assert!(command.contains("--seed 3"));
        assert!(command.contains("--run-id exp-seed-3-rep-0"));
        assert!(command.contains("--out target/eval/exp/runs/exp-seed-3-rep-0"));
    }

    #[test]
    fn row_commands_can_preserve_dry_run_for_matrix_only_plans() {
        let mut config = config();
        config.scenario = "reth-live".into();
        config.preserve_dry_run = true;

        let plan = ExperimentOrchestrator::new(config).unwrap().expand();
        let command = &plan.rows[1].command;

        assert!(command.contains("--dry-run"));
        assert!(command.contains("--seed 3"));
        assert!(command.contains("--run-id exp-seed-3-rep-0"));
    }

    #[test]
    fn orchestrator_writes_run_matrix_schema() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = config();
        config.root_dir = dir.path().join("exp");
        let orchestrator = ExperimentOrchestrator::new(config).unwrap();
        let plan = orchestrator.expand();

        orchestrator.write_artifacts(&plan).unwrap();

        assert!(dir.path().join("exp").join("run-matrix.json").is_file());
        let schema_path = dir
            .path()
            .join("exp")
            .join("planning-schemas")
            .join("run-matrix.schema.json");
        assert!(schema_path.is_file());
        let schema: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(schema_path).unwrap()).unwrap();
        assert_eq!(schema["properties"]["schema_version"]["const"], 1);
        assert_eq!(
            schema["properties"]["rows"]["items"]["required"][0],
            "index"
        );
        validate_json_file_against_schema_text(
            "run-matrix.schema.json",
            RUN_MATRIX_SCHEMA,
            &dir.path().join("exp").join("run-matrix.json"),
        )
        .unwrap();
    }
}
