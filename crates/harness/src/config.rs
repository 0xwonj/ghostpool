use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Number, Value};
use toml::Table;

use crate::error::{HarnessError, HarnessResult, io_error};
use crate::plan::{
    BuilderSpec, EnvironmentSpec, ExecutionPathSpec, InputSpec, MeasurementSpec, OutputSpec,
    PlanFile, ProofSpec, RunPlan, VerifierSpec, WorkloadSpec,
};

#[derive(Debug, Clone)]
struct SectionRow {
    selector: String,
    params: BTreeMap<String, Value>,
}

pub fn load_plan_config(path: &Path) -> HarnessResult<PlanFile> {
    let text = fs::read_to_string(path).map_err(|source| io_error(path, source))?;
    parse_plan_config(&text, &path_to_string(path), path)
}

pub fn parse_plan_config(
    text: &str,
    config_path_label: &str,
    error_path: &Path,
) -> HarnessResult<PlanFile> {
    let value: toml::Value = toml::from_str(text).map_err(|source| HarnessError::Toml {
        path: error_path.to_path_buf(),
        source,
    })?;
    let root = value
        .as_table()
        .ok_or_else(|| HarnessError::InvalidConfig("top-level config must be a table".into()))?;

    let name = string_field(root, "name")?;
    let seed = optional_u64_field(root, "seed")?.unwrap_or(0);
    let environment_rows = expand_required_section(root, "environment", "kind")?;
    let workload_rows = expand_required_section(root, "workload", "kind")?;
    let input_rows = expand_optional_section(root, "input", "kind", "none")?;
    let path_rows = expand_required_section(root, "path", "kind")?;
    let proof_rows = expand_optional_section(root, "proof", "kind", "none")?;
    let verifier_rows = expand_optional_section(root, "verifier", "kind", "none")?;
    let builder_rows = expand_optional_section(root, "builder", "kind", "none")?;
    let measurements = measurements(root)?;

    let mut pending_runs = Vec::new();
    for environment in &environment_rows {
        for workload in &workload_rows {
            for input in &input_rows {
                for path in &path_rows {
                    for proof in &proof_rows {
                        for verifier in &verifier_rows {
                            for builder in &builder_rows {
                                let dimensions = dimensions(
                                    environment,
                                    workload,
                                    input,
                                    path,
                                    proof,
                                    verifier,
                                    builder,
                                );
                                pending_runs.push(PendingRun {
                                    seed,
                                    environment: EnvironmentSpec {
                                        kind: environment.selector.clone(),
                                        params: environment.params.clone(),
                                    },
                                    workload: WorkloadSpec {
                                        kind: workload.selector.clone(),
                                        params: workload.params.clone(),
                                    },
                                    input: InputSpec {
                                        kind: input.selector.clone(),
                                        params: input.params.clone(),
                                    },
                                    path: ExecutionPathSpec {
                                        kind: path.selector.clone(),
                                        params: path.params.clone(),
                                    },
                                    proof: ProofSpec {
                                        kind: proof.selector.clone(),
                                        params: proof.params.clone(),
                                    },
                                    verifier: VerifierSpec {
                                        kind: verifier.selector.clone(),
                                        params: verifier.params.clone(),
                                    },
                                    builder: BuilderSpec {
                                        kind: builder.selector.clone(),
                                        params: builder.params.clone(),
                                    },
                                    measurements: measurements.clone(),
                                    dimensions,
                                });
                            }
                        }
                    }
                }
            }
        }
    }

    let pending_runs = collapse_zero_invalid_fraction_runs(pending_runs);

    if pending_runs.is_empty() {
        return Err(HarnessError::InvalidConfig(
            "config expands to zero run rows".into(),
        ));
    }

    let runs = assign_run_ids(name, pending_runs)?;

    Ok(PlanFile {
        config_name: name.to_owned(),
        config_path: config_path_label.to_owned(),
        generated_at_unix: unix_now(),
        runs,
    })
}

/// `invalid-mix` baseline rows (`invalid_fraction == 0`) exercise no
/// rejection class, so crossing the zero fraction with a `rejection_class`
/// axis would emit one identical baseline run per class. Pin the baseline's
/// class label to `none` and drop the duplicate rows the cross product
/// produced (dimension maps carry every param label, so dimension equality
/// is run equality).
fn collapse_zero_invalid_fraction_runs(pending_runs: Vec<PendingRun>) -> Vec<PendingRun> {
    let mut seen_baselines = HashSet::new();
    let mut collapsed = Vec::with_capacity(pending_runs.len());
    for mut pending in pending_runs {
        let zero_fraction_baseline = pending.workload.kind == "invalid-mix"
            && pending
                .workload
                .params
                .get("invalid_fraction")
                .and_then(Value::as_f64)
                == Some(0.0)
            && pending.workload.params.contains_key("rejection_class");
        if zero_fraction_baseline {
            pending
                .workload
                .params
                .insert("rejection_class".into(), Value::String("none".into()));
            pending
                .dimensions
                .insert("workload_rejection_class".into(), "none".into());
            // Only normalized baseline rows are deduplicated; any other
            // duplicate expansion still fails run-id assignment loudly.
            if !seen_baselines.insert(pending.dimensions.clone()) {
                continue;
            }
        }
        collapsed.push(pending);
    }
    collapsed
}

#[derive(Debug)]
struct PendingRun {
    seed: u64,
    environment: EnvironmentSpec,
    workload: WorkloadSpec,
    input: InputSpec,
    path: ExecutionPathSpec,
    proof: ProofSpec,
    verifier: VerifierSpec,
    builder: BuilderSpec,
    measurements: Vec<MeasurementSpec>,
    dimensions: BTreeMap<String, String>,
}

fn assign_run_ids(name: &str, pending_runs: Vec<PendingRun>) -> HarnessResult<Vec<RunPlan>> {
    let base = slug(name);
    let varying_keys = varying_dimension_keys(&pending_runs);
    let mut used = HashSet::new();
    let mut runs = Vec::with_capacity(pending_runs.len());

    for pending in pending_runs {
        let suffix = varying_keys
            .iter()
            .filter_map(|key| {
                pending
                    .dimensions
                    .get(key)
                    .map(|value| format!("{}-{}", slug(short_dimension_key(key)), slug(value)))
            })
            .filter(|part| !part.is_empty())
            .collect::<Vec<_>>()
            .join("-");

        let run_id = if suffix.is_empty() {
            base.clone()
        } else {
            format!("{base}-{suffix}")
        };

        if !used.insert(run_id.clone()) {
            return Err(HarnessError::InvalidPlan(format!(
                "duplicate run_id generated: {run_id}"
            )));
        }

        let run_root = format!("target/harness/runs/{run_id}");
        runs.push(RunPlan {
            run_id,
            seed: pending.seed,
            environment: pending.environment,
            workload: pending.workload,
            input: pending.input,
            path: pending.path,
            proof: pending.proof,
            verifier: pending.verifier,
            builder: pending.builder,
            measurements: pending.measurements,
            dimensions: pending.dimensions,
            output: OutputSpec { run_root },
        });
    }

    Ok(runs)
}

fn varying_dimension_keys(runs: &[PendingRun]) -> Vec<String> {
    let mut values_by_key: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for run in runs {
        for (key, value) in &run.dimensions {
            values_by_key
                .entry(key.clone())
                .or_default()
                .insert(value.clone());
        }
    }

    values_by_key
        .into_iter()
        .filter_map(|(key, values)| (values.len() > 1).then_some(key))
        .collect()
}

fn dimensions(
    environment: &SectionRow,
    workload: &SectionRow,
    input: &SectionRow,
    path: &SectionRow,
    proof: &SectionRow,
    verifier: &SectionRow,
    builder: &SectionRow,
) -> BTreeMap<String, String> {
    let mut dimensions = BTreeMap::new();
    dimensions.insert("environment".into(), environment.selector.clone());
    dimensions.insert("workload".into(), workload.selector.clone());
    dimensions.insert("input".into(), input.selector.clone());
    dimensions.insert("path".into(), path.selector.clone());
    dimensions.insert("proof_kind".into(), proof.selector.clone());
    dimensions.insert("verifier".into(), verifier.selector.clone());
    dimensions.insert("builder".into(), builder.selector.clone());
    insert_param_dimensions(&mut dimensions, "environment", &environment.params);
    insert_param_dimensions(&mut dimensions, "workload", &workload.params);
    insert_param_dimensions(&mut dimensions, "input", &input.params);
    insert_param_dimensions(&mut dimensions, "path", &path.params);
    insert_param_dimensions(&mut dimensions, "proof", &proof.params);
    insert_param_dimensions(&mut dimensions, "verifier", &verifier.params);
    insert_param_dimensions(&mut dimensions, "builder", &builder.params);
    dimensions
}

fn insert_param_dimensions(
    dimensions: &mut BTreeMap<String, String>,
    prefix: &str,
    params: &BTreeMap<String, Value>,
) {
    for (key, value) in params {
        dimensions.insert(format!("{prefix}_{key}"), value_label(value));
    }
}

fn expand_required_section(
    root: &Table,
    section_name: &str,
    selector_key: &str,
) -> HarnessResult<Vec<SectionRow>> {
    let table = root
        .get(section_name)
        .and_then(toml::Value::as_table)
        .ok_or_else(|| HarnessError::InvalidConfig(format!("missing [{section_name}] section")))?;
    expand_section(table, section_name, selector_key)
}

fn expand_optional_section(
    root: &Table,
    section_name: &str,
    selector_key: &str,
    default_selector: &str,
) -> HarnessResult<Vec<SectionRow>> {
    if let Some(table) = root.get(section_name).and_then(toml::Value::as_table) {
        expand_section(table, section_name, selector_key)
    } else {
        Ok(vec![SectionRow {
            selector: default_selector.to_owned(),
            params: BTreeMap::new(),
        }])
    }
}

fn expand_section(
    table: &Table,
    section_name: &str,
    selector_key: &str,
) -> HarnessResult<Vec<SectionRow>> {
    let selector = string_field(table, selector_key)?;
    let mut rows = vec![BTreeMap::new()];

    for (key, toml_value) in table {
        if key == selector_key {
            continue;
        }

        let values = matrix_values(toml_value, section_name, key)?;
        let mut next_rows = Vec::with_capacity(rows.len() * values.len());
        for row in &rows {
            for value in &values {
                let mut next = row.clone();
                next.insert(key.clone(), value.clone());
                next_rows.push(next);
            }
        }
        rows = next_rows;
    }

    Ok(rows
        .into_iter()
        .map(|params| SectionRow {
            selector: selector.to_owned(),
            params,
        })
        .collect())
}

fn matrix_values(value: &toml::Value, section_name: &str, key: &str) -> HarnessResult<Vec<Value>> {
    match value {
        toml::Value::Array(values) => {
            if values.is_empty() {
                return Err(HarnessError::InvalidConfig(format!(
                    "[{section_name}].{key} must not be an empty array"
                )));
            }
            values
                .iter()
                .map(|value| plan_value(value, section_name, key))
                .collect()
        }
        _ => Ok(vec![plan_value(value, section_name, key)?]),
    }
}

fn plan_value(value: &toml::Value, section_name: &str, key: &str) -> HarnessResult<Value> {
    match value {
        toml::Value::String(value) => Ok(Value::String(value.clone())),
        toml::Value::Integer(value) => Ok(Value::Number(Number::from(*value))),
        toml::Value::Float(value) => Number::from_f64(*value)
            .map(Value::Number)
            .ok_or_else(|| HarnessError::InvalidConfig(format!("[{section_name}].{key} is NaN"))),
        toml::Value::Boolean(value) => Ok(Value::Bool(*value)),
        toml::Value::Array(_) | toml::Value::Table(_) | toml::Value::Datetime(_) => {
            Err(HarnessError::InvalidConfig(format!(
                "[{section_name}].{key} uses an unsupported value type"
            )))
        }
    }
}

fn measurements(root: &Table) -> HarnessResult<Vec<MeasurementSpec>> {
    let table = root
        .get("measure")
        .and_then(toml::Value::as_table)
        .ok_or_else(|| HarnessError::InvalidConfig("missing [measure] section".into()))?;
    let value = table
        .get("metrics")
        .ok_or_else(|| HarnessError::InvalidConfig("missing [measure].metrics".into()))?;

    let names = match value {
        toml::Value::String(name) => vec![name.clone()],
        toml::Value::Array(values) => {
            if values.is_empty() {
                return Err(HarnessError::InvalidConfig(
                    "[measure].metrics must not be empty".into(),
                ));
            }
            values
                .iter()
                .map(|value| {
                    value.as_str().map(str::to_owned).ok_or_else(|| {
                        HarnessError::InvalidConfig(
                            "[measure].metrics must contain only strings".into(),
                        )
                    })
                })
                .collect::<HarnessResult<Vec<_>>>()?
        }
        _ => {
            return Err(HarnessError::InvalidConfig(
                "[measure].metrics must be a string or string array".into(),
            ));
        }
    };

    let mut seen = HashSet::new();
    let mut measurements = Vec::with_capacity(names.len());
    for name in names {
        if !seen.insert(name.clone()) {
            return Err(HarnessError::InvalidConfig(format!(
                "duplicate measurement: {name}"
            )));
        }
        measurements.push(MeasurementSpec { kind: name });
    }

    Ok(measurements)
}

fn string_field<'a>(table: &'a Table, key: &str) -> HarnessResult<&'a str> {
    table
        .get(key)
        .and_then(toml::Value::as_str)
        .ok_or_else(|| HarnessError::InvalidConfig(format!("missing string field `{key}`")))
}

fn optional_u64_field(table: &Table, key: &str) -> HarnessResult<Option<u64>> {
    match table.get(key) {
        Some(value) => value
            .as_integer()
            .ok_or_else(|| HarnessError::InvalidConfig(format!("`{key}` must be an integer")))
            .and_then(|value| {
                u64::try_from(value)
                    .map_err(|_| HarnessError::InvalidConfig(format!("`{key}` must be >= 0")))
            })
            .map(Some),
        None => Ok(None),
    }
}

fn value_label(value: &Value) -> String {
    match value {
        Value::String(value) => value.clone(),
        Value::Number(value) => value.to_string(),
        Value::Bool(value) => value.to_string(),
        Value::Null => "null".into(),
        Value::Array(_) | Value::Object(_) => value.to_string(),
    }
}

fn path_to_string(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

fn short_dimension_key(key: &str) -> &str {
    key.strip_prefix("environment_")
        .or_else(|| key.strip_prefix("workload_"))
        .or_else(|| key.strip_prefix("input_"))
        .or_else(|| key.strip_prefix("path_"))
        .or_else(|| key.strip_prefix("proof_"))
        .or_else(|| key.strip_prefix("verifier_"))
        .or_else(|| key.strip_prefix("builder_"))
        .unwrap_or(key)
}

fn slug(input: &str) -> String {
    let mut output = String::new();
    let mut previous_dash = false;

    for character in input.chars() {
        if character.is_ascii_alphanumeric() {
            output.push(character.to_ascii_lowercase());
            previous_dash = false;
        } else if !previous_dash {
            output.push('-');
            previous_dash = true;
        }
    }

    let output = output.trim_matches('-').to_owned();
    if output.is_empty() {
        "run".into()
    } else {
        output
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    #[test]
    fn expands_matrix_into_explicit_run_rows() {
        let config = r#"
name = "admission-load"
seed = 11

[environment]
kind = "local-synthetic"
users = 4

[workload]
kind = "steady-arrivals"
duration_blocks = 1
arrival_rate = [1, 2]
pool_size = [8, 16]

[input]
kind = "generated-eip1559"

[path]
kind = "admission-runtime"

[proof]
kind = "insecure-native"

[verifier]
kind = "matching"

[builder]
kind = "local-builder"
capacity = 2

[measure]
metrics = ["admission-load"]
"#;

        let plan = parse_plan_config(config, "inline", &PathBuf::from("inline.toml")).unwrap();
        assert_eq!(plan.runs.len(), 4);
        assert!(plan.runs.iter().all(|run| !run.run_id.contains("e1")));
        assert!(
            plan.runs
                .iter()
                .all(|run| run.measurements[0].kind == "admission-load")
        );
    }

    #[test]
    fn rejects_empty_matrix_axis() {
        let config = r#"
name = "empty-axis"

[environment]
kind = "local-synthetic"

[workload]
kind = "steady-arrivals"
samples = []

[path]
kind = "admission-runtime"

[measure]
metrics = ["admission-load"]
"#;

        let error = parse_plan_config(config, "inline", &PathBuf::from("inline.toml"))
            .expect_err("empty axis should fail");
        assert!(error.to_string().contains("empty array"));
    }

    #[test]
    fn zero_invalid_fraction_collapses_class_axis_to_one_baseline_run() {
        let config = r#"
name = "invalid-collapse"

[environment]
kind = "local-synthetic"
users = 4

[workload]
kind = "invalid-mix"
total_transactions = 4
invalid_fraction = [0.0, 0.5]
rejection_class = ["malformed-envelope", "invalid-proof"]
arrival_rate = 2

[input]
kind = "generated-eip1559"

[path]
kind = "admission-runtime"

[proof]
kind = "insecure-native"

[verifier]
kind = "matching"

[builder]
kind = "local-builder"
capacity = 2

[measure]
metrics = ["invalid-workload"]
"#;

        let plan = parse_plan_config(config, "inline", &PathBuf::from("inline.toml")).unwrap();
        // one collapsed baseline + (1 non-zero fraction x 2 classes)
        assert_eq!(plan.runs.len(), 3);
        let baselines = plan
            .runs
            .iter()
            .filter(|run| run.dimensions["workload_invalid_fraction"] == "0.0")
            .collect::<Vec<_>>();
        assert_eq!(baselines.len(), 1);
        assert_eq!(baselines[0].dimensions["workload_rejection_class"], "none");
        assert_eq!(
            baselines[0].workload.params["rejection_class"]
                .as_str()
                .unwrap(),
            "none"
        );
    }

    #[test]
    fn rejects_duplicate_run_ids() {
        let config = r#"
name = "duplicate-axis"

[environment]
kind = "local-synthetic"
users = [1, 1]

[workload]
kind = "steady-arrivals"
duration_blocks = 1
arrival_rate = 1

[input]
kind = "generated-eip1559"

[path]
kind = "admission-runtime"

[proof]
kind = "insecure-native"

[verifier]
kind = "matching"

[builder]
kind = "local-builder"
capacity = 1

[measure]
metrics = ["admission-load"]
"#;

        let error = parse_plan_config(config, "inline", &PathBuf::from("inline.toml"))
            .expect_err("duplicate expanded rows should fail");
        assert!(error.to_string().contains("duplicate run_id"));
    }

    #[test]
    fn verifier_worker_sweep_string_does_not_expand_corpus_runs() {
        let config = r#"
name = "proof-corpus"

[environment]
kind = "local-synthetic"
users = 1

[workload]
kind = "generated-proof-corpus"
samples = 1

[input]
kind = "generated-eip1559"

[path]
kind = "proof-corpus-runtime"

[proof]
kind = "sp1-compressed"

[verifier]
kind = "matching"
worker_sweep = "1,2"
replay_iterations = 5

[builder]
kind = "none"

[measure]
metrics = ["verifier-throughput"]
"#;

        let plan = parse_plan_config(config, "inline", &PathBuf::from("inline.toml")).unwrap();
        assert_eq!(plan.runs.len(), 1);
        assert_eq!(
            plan.runs[0].verifier.params["worker_sweep"]
                .as_str()
                .unwrap(),
            "1,2"
        );
        assert_eq!(
            plan.runs[0].verifier.params["replay_iterations"]
                .as_u64()
                .unwrap(),
            5
        );
    }

    #[test]
    fn expands_runtime_component_specs() {
        let config = r#"
name = "admission-runtime"

[environment]
kind = "local-synthetic"
users = 4

[workload]
kind = "steady-arrivals"
duration_blocks = 1
arrival_rate = 2

[input]
kind = "generated-eip1559"

[path]
kind = "admission-runtime"

[proof]
kind = "insecure-native"

[verifier]
kind = "matching"
workers = [1, 2]

[builder]
kind = "local-builder"
capacity = 2

[measure]
metrics = ["admission-load"]
"#;

        let plan = parse_plan_config(config, "inline", &PathBuf::from("inline.toml")).unwrap();

        assert_eq!(plan.runs.len(), 2);
        assert_eq!(plan.runs[0].input.kind, "generated-eip1559");
        assert_eq!(plan.runs[0].verifier.kind, "matching");
        assert_eq!(plan.runs[0].builder.kind, "local-builder");
        assert_eq!(plan.runs[0].dimensions["path"], "admission-runtime");
    }
}
