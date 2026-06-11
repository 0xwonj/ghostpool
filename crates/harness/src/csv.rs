use std::fs;
use std::path::Path;

use crate::error::{HarnessError, HarnessResult, io_error};

#[derive(Debug, Clone)]
pub struct CsvTable {
    pub header: Vec<String>,
    pub records: Vec<Vec<String>>,
}

pub fn read_table(path: &Path) -> HarnessResult<CsvTable> {
    let text = fs::read_to_string(path).map_err(|source| io_error(path, source))?;
    let mut lines = text.lines();
    let header_line = lines.next().ok_or_else(|| HarnessError::InvalidCsv {
        path: path.to_path_buf(),
        message: "missing header".into(),
    })?;
    let header = parse_record(header_line).map_err(|message| HarnessError::InvalidCsv {
        path: path.to_path_buf(),
        message,
    })?;

    let mut records = Vec::new();
    for (line_index, line) in lines.enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let record = parse_record(line).map_err(|message| HarnessError::InvalidCsv {
            path: path.to_path_buf(),
            message: format!("line {}: {message}", line_index + 2),
        })?;
        if record.len() != header.len() {
            return Err(HarnessError::InvalidCsv {
                path: path.to_path_buf(),
                message: format!("line {} has wrong field count", line_index + 2),
            });
        }
        records.push(record);
    }

    Ok(CsvTable { header, records })
}

pub fn record(fields: &[String]) -> String {
    fields
        .iter()
        .map(|field| csv_field(field))
        .collect::<Vec<_>>()
        .join(",")
}

pub fn csv_field(field: &str) -> String {
    if field.contains(',') || field.contains('"') || field.contains('\n') || field.contains('\r') {
        format!("\"{}\"", field.replace('"', "\"\""))
    } else {
        field.to_owned()
    }
}

fn parse_record(line: &str) -> Result<Vec<String>, String> {
    let mut fields = Vec::new();
    let mut field = String::new();
    let mut chars = line.chars().peekable();
    let mut in_quotes = false;

    while let Some(character) = chars.next() {
        match character {
            '"' if in_quotes && chars.peek() == Some(&'"') => {
                chars.next();
                field.push('"');
            }
            '"' => {
                in_quotes = !in_quotes;
            }
            ',' if !in_quotes => {
                fields.push(std::mem::take(&mut field));
            }
            _ => field.push(character),
        }
    }

    if in_quotes {
        return Err("unterminated quoted field".into());
    }
    fields.push(field);
    Ok(fields)
}
