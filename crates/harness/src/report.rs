use std::path::Path;

use crate::dataset;
use crate::error::HarnessResult;
use crate::metrics::Summary;
use crate::runner::Manifest;

pub fn write_report_from_run_root(run_root: &Path, out: &Path) -> HarnessResult<()> {
    let summary: Summary = dataset::read_json(&run_root.join("summary.json"))?;
    let manifest: Option<Manifest> = dataset::read_json(&run_root.join("manifest.json")).ok();
    write_report(&summary, manifest.as_ref(), out)
}

pub fn write_report(
    summary: &Summary,
    manifest: Option<&Manifest>,
    out: &Path,
) -> HarnessResult<()> {
    let mut report = String::new();
    report.push_str("# GhostPool Harness Run Report\n\n");

    if let Some(manifest) = manifest {
        report.push_str("## Run\n\n");
        report.push_str(&format!("- config: `{}`\n", manifest.config_path));
        report.push_str(&format!("- plan: `{}`\n", manifest.plan_path));
        report.push_str(&format!("- command: `{}`\n", manifest.command));
        report.push_str(&format!("- host: `{}`\n", manifest.host));
        write_list(&mut report, "execution paths", &manifest.execution_paths);
        write_list(&mut report, "proof kinds", &manifest.proof_kinds);
        write_list(&mut report, "evidence kinds", &manifest.evidence_kinds);
        write_list(&mut report, "input sets", &manifest.input_sets);
        if let Some(commit) = &manifest.git_commit {
            report.push_str(&format!("- git commit: `{commit}`\n"));
        }
        if let Some(dirty) = manifest.git_dirty {
            report.push_str(&format!("- git dirty: `{dirty}`\n"));
        }
        report.push('\n');
    }

    report.push_str("## Summary\n\n");
    report.push_str(&format!("- run count: `{}`\n", summary.run_count));
    report.push_str(&format!("- metric rows: `{}`\n\n", summary.metric_count));

    report.push_str("## Metrics\n\n");
    report.push_str("| metric | count | min | max | sum | unit |\n");
    report.push_str("| --- | ---: | ---: | ---: | ---: | --- |\n");
    for (metric, values) in &summary.metrics {
        report.push_str(&format!(
            "| {} | {} | {} | {} | {} | {} |\n",
            metric, values.count, values.min, values.max, values.sum, values.unit
        ));
    }

    dataset::write_text(out, &report)
}

fn write_list(report: &mut String, label: &str, values: &[String]) {
    if values.is_empty() {
        return;
    }
    let rendered = values
        .iter()
        .map(|value| format!("`{value}`"))
        .collect::<Vec<_>>()
        .join(", ");
    report.push_str(&format!("- {label}: {rendered}\n"));
}
