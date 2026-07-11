use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::csv;
use crate::dataset;
use crate::error::HarnessResult;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeTrace {
    pub run_id: String,
    pub evidence_kind: String,
    pub events: Vec<RuntimeEvent>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeEvent {
    pub run_id: String,
    pub kind: String,
    pub sequence: u64,
    pub logical_time: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block_number: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tx_index: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_index: Option<u64>,
    #[serde(default)]
    pub fields: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Copy)]
pub struct EventRef {
    pub logical_time: u64,
    pub block_number: Option<u64>,
    pub tx_index: Option<u64>,
    pub user_index: Option<u64>,
}

impl RuntimeTrace {
    pub fn new(run_id: impl Into<String>, evidence_kind: impl Into<String>) -> Self {
        Self {
            run_id: run_id.into(),
            evidence_kind: evidence_kind.into(),
            events: Vec::new(),
        }
    }

    pub fn push(
        &mut self,
        kind: impl Into<String>,
        event_ref: EventRef,
        fields: BTreeMap<String, String>,
    ) {
        self.events.push(RuntimeEvent {
            run_id: self.run_id.clone(),
            kind: kind.into(),
            sequence: self.events.len() as u64,
            logical_time: event_ref.logical_time,
            block_number: event_ref.block_number,
            tx_index: event_ref.tx_index,
            user_index: event_ref.user_index,
            fields,
        });
    }

    pub fn events_of_kind<'a>(&'a self, kind: &'a str) -> impl Iterator<Item = &'a RuntimeEvent> {
        self.events.iter().filter(move |event| event.kind == kind)
    }
}

/// Read back a `trace.jsonl` written by [`write_jsonl`] as a flat event list.
///
/// Events from multiple runs come back in file order; callers group by
/// `run_id` when they need per-run views.
pub fn read_jsonl(path: &Path) -> HarnessResult<Vec<RuntimeEvent>> {
    let raw = std::fs::read_to_string(path).map_err(|source| crate::error::HarnessError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    raw.lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            serde_json::from_str(line).map_err(|source| crate::error::HarnessError::Json {
                path: path.to_path_buf(),
                source,
            })
        })
        .collect()
}

pub fn write_jsonl(path: &Path, traces: &[RuntimeTrace]) -> HarnessResult<()> {
    let mut output = String::new();
    for trace in traces {
        for event in &trace.events {
            output.push_str(&serde_json::to_string(event).map_err(|source| {
                crate::error::HarnessError::Json {
                    path: path.to_path_buf(),
                    source,
                }
            })?);
            output.push('\n');
        }
    }
    dataset::write_text(path, &output)
}

pub fn write_trace_table(path: &Path, traces: &[RuntimeTrace]) -> HarnessResult<()> {
    let mut columns = BTreeMap::new();
    for trace in traces {
        for event in &trace.events {
            for key in event.fields.keys() {
                columns.insert(key.clone(), ());
            }
        }
    }
    let field_columns = columns.into_keys().collect::<Vec<_>>();
    let mut header = vec![
        "run_id".to_owned(),
        "kind".to_owned(),
        "sequence".to_owned(),
        "logical_time".to_owned(),
        "block_number".to_owned(),
        "tx_index".to_owned(),
        "user_index".to_owned(),
    ];
    header.extend(field_columns.iter().cloned());

    let mut output = csv::record(&header);
    output.push('\n');
    for trace in traces {
        for event in &trace.events {
            let mut row = vec![
                event.run_id.clone(),
                event.kind.clone(),
                event.sequence.to_string(),
                event.logical_time.to_string(),
                event
                    .block_number
                    .map(|value| value.to_string())
                    .unwrap_or_default(),
                event
                    .tx_index
                    .map(|value| value.to_string())
                    .unwrap_or_default(),
                event
                    .user_index
                    .map(|value| value.to_string())
                    .unwrap_or_default(),
            ];
            row.extend(
                field_columns
                    .iter()
                    .map(|column| event.fields.get(column).cloned().unwrap_or_default()),
            );
            output.push_str(&csv::record(&row));
            output.push('\n');
        }
    }

    dataset::write_text(path, &output)
}

pub fn fields(
    entries: impl IntoIterator<Item = (&'static str, String)>,
) -> BTreeMap<String, String> {
    entries
        .into_iter()
        .map(|(key, value)| (key.to_owned(), value))
        .collect()
}
