use std::fs;
use std::io::Write;
use std::path::Path;

use serde::{Serialize, de::DeserializeOwned};

use crate::error::{HarnessError, HarnessResult, io_error};
use crate::plan::PlanFile;

pub fn read_plan_file(path: &Path) -> HarnessResult<PlanFile> {
    read_json(path)
}

pub fn read_json<T: DeserializeOwned>(path: &Path) -> HarnessResult<T> {
    let bytes = fs::read(path).map_err(|source| io_error(path, source))?;
    serde_json::from_slice(&bytes).map_err(|source| HarnessError::Json {
        path: path.to_path_buf(),
        source,
    })
}

pub fn write_json_pretty<T: Serialize>(path: &Path, value: &T) -> HarnessResult<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|source| io_error(parent, source))?;
    }
    let mut file = fs::File::create(path).map_err(|source| io_error(path, source))?;
    serde_json::to_writer_pretty(&mut file, value).map_err(|source| HarnessError::Json {
        path: path.to_path_buf(),
        source,
    })?;
    file.write_all(b"\n")
        .map_err(|source| io_error(path, source))?;
    Ok(())
}

pub fn write_text(path: &Path, text: &str) -> HarnessResult<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|source| io_error(parent, source))?;
    }
    fs::write(path, text).map_err(|source| io_error(path, source))
}
