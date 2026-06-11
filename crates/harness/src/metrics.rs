use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::csv;
use crate::dataset;
use crate::error::{HarnessError, HarnessResult};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetricRow {
    pub run_id: String,
    pub metric: String,
    pub value: f64,
    pub unit: String,
    #[serde(default)]
    pub dimensions: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Summary {
    pub run_count: usize,
    pub metric_count: usize,
    pub metrics: BTreeMap<String, MetricSummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetricSummary {
    pub count: usize,
    pub sum: f64,
    pub min: f64,
    pub max: f64,
    pub unit: String,
}

pub fn metric_row(
    run_id: &str,
    metric: &str,
    value: f64,
    unit: &str,
    dimensions: &BTreeMap<String, String>,
) -> HarnessResult<MetricRow> {
    if !value.is_finite() {
        return Err(HarnessError::InvalidMetric(format!(
            "{metric} for {run_id} is not finite"
        )));
    }

    Ok(MetricRow {
        run_id: run_id.to_owned(),
        metric: metric.to_owned(),
        value,
        unit: unit.to_owned(),
        dimensions: dimensions.clone(),
    })
}

pub fn summarize(rows: &[MetricRow]) -> Summary {
    let mut run_ids = BTreeSet::new();
    let mut metrics = BTreeMap::new();

    for row in rows {
        run_ids.insert(row.run_id.clone());
        metrics
            .entry(row.metric.clone())
            .and_modify(|summary: &mut MetricSummary| {
                summary.count += 1;
                summary.sum += row.value;
                summary.min = summary.min.min(row.value);
                summary.max = summary.max.max(row.value);
                if summary.unit != row.unit {
                    summary.unit = "mixed".into();
                }
            })
            .or_insert_with(|| MetricSummary {
                count: 1,
                sum: row.value,
                min: row.value,
                max: row.value,
                unit: row.unit.clone(),
            });
    }

    Summary {
        run_count: run_ids.len(),
        metric_count: rows.len(),
        metrics,
    }
}

pub fn write_metrics_csv(path: &Path, rows: &[MetricRow]) -> HarnessResult<()> {
    let dimension_columns = dimension_columns(rows);
    let mut output = String::new();
    let mut header = vec![
        "run_id".to_owned(),
        "metric".to_owned(),
        "value".to_owned(),
        "unit".to_owned(),
    ];
    header.extend(dimension_columns.iter().cloned());
    output.push_str(&csv::record(&header));
    output.push('\n');

    for row in rows {
        if !row.value.is_finite() {
            return Err(HarnessError::InvalidMetric(format!(
                "{} for {} is not finite",
                row.metric, row.run_id
            )));
        }

        let mut fields = vec![
            row.run_id.clone(),
            row.metric.clone(),
            row.value.to_string(),
            row.unit.clone(),
        ];
        fields.extend(
            dimension_columns
                .iter()
                .map(|column| row.dimensions.get(column).cloned().unwrap_or_default()),
        );
        output.push_str(&csv::record(&fields));
        output.push('\n');
    }

    dataset::write_text(path, &output)
}

pub fn read_metrics_csv(path: &Path) -> HarnessResult<Vec<MetricRow>> {
    let table = csv::read_table(path)?;
    let header = table.header;

    if header.len() < 4 || header[0] != "run_id" || header[1] != "metric" || header[2] != "value" {
        return Err(HarnessError::InvalidCsv {
            path: path.to_path_buf(),
            message: "unexpected metrics header".into(),
        });
    }

    let dimension_columns = header[4..].to_vec();
    let mut rows = Vec::new();

    for (record_index, fields) in table.records.into_iter().enumerate() {
        let value = fields[2]
            .parse::<f64>()
            .map_err(|_| HarnessError::InvalidCsv {
                path: path.to_path_buf(),
                message: format!("line {} has invalid numeric value", record_index + 2),
            })?;
        let mut dimensions = BTreeMap::new();
        for (column, field) in dimension_columns.iter().zip(fields[4..].iter()) {
            if !field.is_empty() {
                dimensions.insert(column.clone(), field.clone());
            }
        }
        rows.push(MetricRow {
            run_id: fields[0].clone(),
            metric: fields[1].clone(),
            value,
            unit: fields[3].clone(),
            dimensions,
        });
    }

    Ok(rows)
}

fn dimension_columns(rows: &[MetricRow]) -> Vec<String> {
    rows.iter()
        .flat_map(|row| row.dimensions.keys().cloned())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    #[test]
    fn rejects_non_finite_metrics() {
        let dimensions = BTreeMap::new();
        let error = metric_row("run", "bad", f64::INFINITY, "bytes", &dimensions)
            .expect_err("infinite metric should fail");
        assert!(error.to_string().contains("not finite"));
    }

    #[test]
    fn writes_and_reads_metrics_csv() {
        let mut dimensions = BTreeMap::new();
        dimensions.insert("payload".into(), "256".into());
        let row = metric_row("run-1", "payload_bytes", 256.0, "bytes", &dimensions).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("metrics.csv");

        write_metrics_csv(&path, &[row]).unwrap();
        let rows = read_metrics_csv(&path).unwrap();

        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].run_id, "run-1");
        assert_eq!(rows[0].dimensions["payload"], "256");
    }
}
