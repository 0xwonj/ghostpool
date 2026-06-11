use std::collections::BTreeMap;

use serde_json::Value;

use crate::error::{HarnessError, HarnessResult};

pub fn optional_u64(params: &BTreeMap<String, Value>, key: &str) -> HarnessResult<Option<u64>> {
    let Some(value) = params.get(key) else {
        return Ok(None);
    };
    value
        .as_u64()
        .map(Some)
        .ok_or_else(|| HarnessError::InvalidPlan(format!("`{key}` must be a non-negative integer")))
}

pub fn optional_f64(params: &BTreeMap<String, Value>, key: &str) -> HarnessResult<Option<f64>> {
    let Some(value) = params.get(key) else {
        return Ok(None);
    };
    let parsed = value
        .as_f64()
        .ok_or_else(|| HarnessError::InvalidPlan(format!("`{key}` must be a finite number")))?;
    if !parsed.is_finite() {
        return Err(HarnessError::InvalidPlan(format!("`{key}` must be finite")));
    }
    Ok(Some(parsed))
}

pub fn optional_string(
    params: &BTreeMap<String, Value>,
    key: &str,
) -> HarnessResult<Option<String>> {
    let Some(value) = params.get(key) else {
        return Ok(None);
    };
    value
        .as_str()
        .map(|value| Some(value.to_owned()))
        .ok_or_else(|| HarnessError::InvalidPlan(format!("`{key}` must be a string")))
}

pub fn required_string(
    params: &BTreeMap<String, Value>,
    key: &str,
    context: &str,
) -> HarnessResult<String> {
    optional_string(params, key)?.ok_or_else(|| {
        HarnessError::InvalidPlan(format!("{context} is missing required parameter `{key}`"))
    })
}
