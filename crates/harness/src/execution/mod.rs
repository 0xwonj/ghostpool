mod admission_runtime;
mod proof_corpus_runtime;

use crate::error::{HarnessError, HarnessResult};
use crate::metrics::MetricRow;
use crate::plan::RunPlan;
use crate::runtime::trace::RuntimeTrace;

#[derive(Debug)]
pub struct ExecutionOutput {
    pub metrics: Vec<MetricRow>,
    pub trace: Option<RuntimeTrace>,
}

pub fn execute(run: &RunPlan) -> HarnessResult<ExecutionOutput> {
    match run.path.kind.as_str() {
        "admission-runtime" => admission_runtime::execute(run),
        "proof-corpus-runtime" => proof_corpus_runtime::execute(run),
        other => Err(HarnessError::UnsupportedRun(format!(
            "{} uses unsupported execution path `{other}`",
            run.run_id
        ))),
    }
}
