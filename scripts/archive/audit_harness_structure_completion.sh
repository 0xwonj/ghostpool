#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'USAGE'
Audit whether the GhostPool paper-evaluation harness-structure milestone is complete.

Usage:
  scripts/audit_harness_structure_completion.sh --suite-root <dir> [options]

Options:
  --suite-root <dir>       Final-suite-ready root to audit.
  --paper-goal-audit <json>
                            Full-goal audit report to inspect.
                            Default: <suite-root>/operator/paper-goal-completion-audit.json.
  --out <json>             Harness-structure audit report path.
                            Default: <suite-root>/operator/harness-structure-completion-audit.json.
  -h, --help               Show this help.

This audit intentionally stops at the harness-structure milestone. It may
return complete while the full paper-result audit is still blocked on real E10
operator/Reth evidence, final strict aggregation, and paper figures.
USAGE
}

suite_root=""
paper_goal_audit=""
out=""

require_value() {
  local option="$1"
  local value="${2:-}"
  if [[ -z "${value}" ]]; then
    echo "${option} requires a value" >&2
    exit 2
  fi
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --suite-root)
      require_value "$1" "${2:-}"
      suite_root="$2"
      shift 2
      ;;
    --paper-goal-audit)
      require_value "$1" "${2:-}"
      paper_goal_audit="$2"
      shift 2
      ;;
    --out)
      require_value "$1" "${2:-}"
      out="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [[ -z "${suite_root}" ]]; then
  echo "--suite-root is required" >&2
  usage >&2
  exit 2
fi

if [[ -z "${paper_goal_audit}" ]]; then
  paper_goal_audit="${suite_root}/operator/paper-goal-completion-audit.json"
fi

if [[ -z "${out}" ]]; then
  out="${suite_root}/operator/harness-structure-completion-audit.json"
fi

ids=()
requirements=()
evidence=()
statuses=()
details=()

add_check() {
  ids+=("$1")
  requirements+=("$2")
  evidence+=("$3")
  statuses+=("$4")
  details+=("$5")
}

json_escape() {
  local value="$1"
  value="${value//\\/\\\\}"
  value="${value//\"/\\\"}"
  value="${value//$'\n'/\\n}"
  value="${value//$'\r'/\\r}"
  value="${value//$'\t'/\\t}"
  printf '%s' "${value}"
}

jq_available() {
  command -v jq >/dev/null 2>&1
}

canonical_dir() {
  local path="$1"
  if [[ -d "${path}" ]]; then
    (cd "${path}" && pwd -P)
  else
    printf ''
  fi
}

git_clean_status() {
  git status --short --untracked-files=no 2>/dev/null || true
}

check_file() {
  local id="$1"
  local requirement="$2"
  local path="$3"
  if [[ -f "${path}" ]]; then
    add_check "${id}" "${requirement}" "${path}" "pass" "file exists"
  else
    add_check "${id}" "${requirement}" "${path}" "fail" "file is missing"
  fi
}

check_executable() {
  local id="$1"
  local requirement="$2"
  local path="$3"
  if [[ -x "${path}" ]]; then
    add_check "${id}" "${requirement}" "${path}" "pass" "executable exists"
  else
    add_check "${id}" "${requirement}" "${path}" "fail" "executable is missing"
  fi
}

check_file "master_plan" \
  "Harness source-of-truth plan must exist." \
  "docs/paper-evaluation-master-plan.md"
check_file "completion_audit_doc" \
  "Harness/full-result boundary must be documented." \
  "docs/paper-evaluation-completion-audit.md"
check_executable "assemble_final_suite" \
  "Harness must assemble the local E1-E9 suite root." \
  "scripts/assemble_final_suite.sh"
check_executable "e10_operator_workflow" \
  "Harness must expose the real Reth/SP1/operator E10 workflow." \
  "scripts/e10_operator_run.sh"
check_executable "e10_readiness_gate" \
  "Harness must fail closed before real E10 inputs are available." \
  "scripts/e10_readiness_report.sh"
check_executable "e10_environment_probe" \
  "Harness must record sanitized Reth/operator environment discovery." \
  "scripts/e10_env_probe.sh"
check_executable "e10_operator_handoff" \
  "Harness must generate the suite-root E10 operator handoff." \
  "scripts/e10_operator_handoff.sh"
check_executable "e10_live_submit_packer" \
  "Harness must package operator live-submit records without manual JSON assembly." \
  "scripts/e10_live_submit_pack.sh"
check_executable "e10_operator_provenance_helper" \
  "Harness must compute source provenance fields from operator-supplied command and transcript files without fabricating evidence." \
  "scripts/e10_operator_provenance.sh"
check_executable "final_suite_launcher" \
  "Harness must expose one fail-closed final suite launcher." \
  "scripts/final_paper_suite.sh"
check_executable "harness_verification_launcher" \
  "Harness must expose a focused verification launcher that cannot pass through stale zero-test filters." \
  "scripts/verify_harness_structure.sh"
if grep -q -- '-- --list' "scripts/verify_harness_structure.sh" \
  && grep -q 'aggregate_suite_requires_e10_reth_live_submission_package' "scripts/verify_harness_structure.sh" \
  && grep -q 'aggregate_suite_audits_e5_calibration_source_files' "scripts/verify_harness_structure.sh" \
  && grep -q 'aggregate_suite_accepts_complete_e4_fixture_matrix' "scripts/verify_harness_structure.sh" \
  && grep -q 'aggregate_suite_requires_full_e8_retention_reorg_matrix' "scripts/verify_harness_structure.sh" \
  && grep -q 'aggregate_keeps_dirty_runs_out_of_paper_usable_outputs' "scripts/verify_harness_structure.sh"; then
  add_check "harness_verification_test_name_gate" \
    "Focused harness verification must prove the required test filters still map to real tests." \
    "scripts/verify_harness_structure.sh" \
    "pass" \
    "verification launcher checks cargo test -- --list for E4, E5, E8 mixed namespace, E10, and dirty-provenance tests before running filtered gates"
else
  add_check "harness_verification_test_name_gate" \
    "Focused harness verification must prove the required test filters still map to real tests." \
    "scripts/verify_harness_structure.sh" \
    "fail" \
    "verification launcher does not visibly guard against stale zero-test cargo filters"
fi
if grep -q 'completion_audit_passed' "scripts/final_paper_suite.sh" \
  && grep -q 'final paper suite audit did not pass' "scripts/final_paper_suite.sh" \
  && grep -q -- '--no-figures' "scripts/final_paper_suite.sh"; then
  add_check "final_suite_completion_audit_gate" \
    "The final suite launcher must run the completion audit even when figure rendering is skipped." \
    "scripts/final_paper_suite.sh" \
    "pass" \
    "final_paper_suite records completion-audit status and exits nonzero when the audit does not pass"
else
  add_check "final_suite_completion_audit_gate" \
    "The final suite launcher must run the completion audit even when figure rendering is skipped." \
    "scripts/final_paper_suite.sh" \
    "fail" \
    "final_paper_suite does not visibly record and enforce the completion audit after final aggregation"
fi
if grep -q 'write_final_suite_report "blocked" "e10_readiness"' "scripts/final_paper_suite.sh" \
  && grep -q '"run_status"' "scripts/final_paper_suite.sh" \
  && grep -q '"readiness_status"' "scripts/final_paper_suite.sh" \
  && grep -q '"readiness_failed_checks"' "scripts/final_paper_suite.sh" \
  && grep -q 'final_suite_blocked_status' "scripts/verify_harness_structure.sh" \
  && grep -q 'GHOSTPOOL_RETH_DB' "scripts/verify_harness_structure.sh" \
  && grep -q 'blocked-readiness report' "scripts/verify_harness_structure.sh"; then
  add_check "final_suite_blocked_readiness_report_gate" \
    "The final suite launcher must leave a top-level report even when real E10 readiness is blocked." \
    "scripts/final_paper_suite.sh" \
    "pass" \
    "final_paper_suite writes final-paper-suite-report.json with run_status, blocked_stage, readiness_status, failed/warning readiness checks, and output targets when E10 readiness fails; the harness verifier exercises that path"
else
  add_check "final_suite_blocked_readiness_report_gate" \
    "The final suite launcher must leave a top-level report even when real E10 readiness is blocked." \
    "scripts/final_paper_suite.sh" \
    "fail" \
    "final_paper_suite or verify_harness_structure does not visibly preserve a machine-readable blocked-readiness report"
fi
check_file "figure_renderer" \
  "Harness must include the final figure renderer." \
  "scripts/render_paper_figures.py"
if grep -q -- '--allow-incomplete' "scripts/render_paper_figures.py" \
  && grep -q 'all_required_paper_usable' "scripts/render_paper_figures.py" \
  && grep -q 'admission_mode' "scripts/render_paper_figures.py" \
  && ! grep -q -- '--allow-incomplete' "scripts/final_paper_suite.sh"; then
  add_check "figure_renderer_completion_gate" \
    "The figure renderer must fail closed on incomplete suites unless explicitly used for diagnostics." \
    "scripts/render_paper_figures.py" \
    "pass" \
    "render_paper_figures requires strict complete suite admission by default and final_paper_suite does not pass --allow-incomplete"
else
  add_check "figure_renderer_completion_gate" \
    "The figure renderer must fail closed on incomplete suites unless explicitly used for diagnostics." \
    "scripts/render_paper_figures.py" \
    "fail" \
    "figure rendering can still accept incomplete packages on the final-suite path"
fi

if grep -q 'figure-index.md' "scripts/render_paper_figures.py" \
  && grep -q 'figure-index.csv' "scripts/render_paper_figures.py" \
  && grep -q 'latex_label' "scripts/render_paper_figures.py" \
  && grep -q 'caption' "scripts/render_paper_figures.py" \
  && grep -q 'claim' "scripts/render_paper_figures.py" \
  && grep -q 'scope' "scripts/render_paper_figures.py" \
  && grep -q 'figure_metadata_missing_count' "scripts/audit_paper_goal_completion.sh" \
  && grep -q 'figure_index_failures' "scripts/audit_paper_goal_completion.sh"; then
  add_check "figure_renderer_index_gate" \
    "The figure renderer must emit paper-facing captions, claim boundaries, and index files that the final audit enforces." \
    "scripts/render_paper_figures.py" \
    "pass" \
    "render_paper_figures writes manifest metadata plus markdown/CSV figure indexes, and the full-goal audit requires them for final paper figures"
else
  add_check "figure_renderer_index_gate" \
    "The figure renderer must emit paper-facing captions, claim boundaries, and index files that the final audit enforces." \
    "scripts/render_paper_figures.py" \
    "fail" \
    "figure renderer or full-goal audit does not visibly enforce paper-facing figure index metadata"
fi

if grep -q 'diagnostic-paper-figures' "scripts/verify_harness_structure.sh" \
  && grep -q -- '--allow-incomplete' "scripts/verify_harness_structure.sh" \
  && grep -q 'paper figures require a complete strict suite package' "scripts/verify_harness_structure.sh" \
  && grep -q 'diagnostic_figure_count' "scripts/verify_harness_structure.sh" \
  && grep -q 'suite_coverage' "scripts/verify_harness_structure.sh" \
  && grep -q 'e2_prover_latency_cdf' "scripts/verify_harness_structure.sh" \
  && grep -q 'e3_verifier_latency' "scripts/verify_harness_structure.sh" \
  && grep -q 'e3_verifier_throughput' "scripts/verify_harness_structure.sh" \
  && grep -q 'e4_e5_mempool_scale_prepared' "scripts/verify_harness_structure.sh" \
  && grep -q 'e5_modeled_queue_depth' "scripts/verify_harness_structure.sh" \
  && grep -q 'e7_rejection_coverage' "scripts/verify_harness_structure.sh" \
  && grep -q 'e8_retention_namespace' "scripts/verify_harness_structure.sh" \
  && grep -q 'e9_envelope_size_breakdown' "scripts/verify_harness_structure.sh" \
  && grep -q 'latency_p95_by_stage' "scripts/verify_harness_structure.sh"; then
  add_check "figure_renderer_diagnostic_smoke_gate" \
    "Focused harness verification must exercise figure rendering while preserving the fail-closed final path." \
    "scripts/verify_harness_structure.sh" \
    "pass" \
    "verification launcher renders diagnostic SVGs from the strict pre-E10 package, requires named paper-specific figure kinds, and confirms the renderer rejects that incomplete package without --allow-incomplete"
else
  add_check "figure_renderer_diagnostic_smoke_gate" \
    "Focused harness verification must exercise figure rendering while preserving the fail-closed final path." \
    "scripts/verify_harness_structure.sh" \
    "fail" \
    "verification launcher does not visibly exercise diagnostic figure rendering, named paper-specific rendering, and incomplete-suite rejection"
fi

if grep -q 'scripts/e10_operator_provenance.sh' "scripts/verify_harness_structure.sh" \
  && grep -q 'source-provenance.json' "scripts/verify_harness_structure.sh" \
  && grep -q 'leaks endpoint secrets' "scripts/verify_harness_structure.sh"; then
  add_check "e10_operator_provenance_smoke_gate" \
    "Focused harness verification must exercise source-provenance hashing and endpoint redaction." \
    "scripts/verify_harness_structure.sh" \
    "pass" \
    "verification launcher runs the operator provenance helper and checks hash shape plus endpoint secret redaction"
else
  add_check "e10_operator_provenance_smoke_gate" \
    "Focused harness verification must exercise source-provenance hashing and endpoint redaction." \
    "scripts/verify_harness_structure.sh" \
    "fail" \
    "verification launcher does not visibly smoke test the E10 operator provenance helper"
fi

if grep -q 'scripts/e10_operator_handoff.sh' "scripts/verify_harness_structure.sh" \
  && grep -q 'handoff-manifest.json' "scripts/verify_harness_structure.sh" \
  && grep -q 'required command/input metadata' "scripts/verify_harness_structure.sh" \
  && grep -q 'make-disposable-scalar.sh' "scripts/verify_harness_structure.sh" \
  && grep -q 'live-submit evidence is ready' "scripts/verify_harness_structure.sh" \
  && grep -q 'idempotent driver' "scripts/verify_harness_structure.sh"; then
  add_check "e10_operator_handoff_generation_smoke_gate" \
    "Focused harness verification must regenerate the E10 operator handoff from the checked-in generator." \
    "scripts/verify_harness_structure.sh" \
    "pass" \
    "verification launcher regenerates a temporary E10 handoff, syntax-checks its generated scripts, and checks final command/input metadata plus prepare/final sequencing text"
else
  add_check "e10_operator_handoff_generation_smoke_gate" \
    "Focused harness verification must regenerate the E10 operator handoff from the checked-in generator." \
    "scripts/verify_harness_structure.sh" \
    "fail" \
    "verification launcher does not visibly regenerate and inspect a temporary E10 operator handoff"
fi

if grep -q 'GHOSTPOOL_LIVE_SUBMIT_EVIDENCE=""' "scripts/final_paper_suite.sh" \
  && grep -q 'not readable yet' "scripts/e10_readiness_report.sh"; then
  add_check "e10_prepare_only_live_submit_boundary" \
    "Prepare-only E10 execution must ignore future live-submit evidence paths instead of importing or failing on them." \
    "scripts/final_paper_suite.sh" \
    "pass" \
    "prepare-only clears GHOSTPOOL_LIVE_SUBMIT_EVIDENCE and readiness allows future evidence paths only under --allow-missing-live-submit"
else
  add_check "e10_prepare_only_live_submit_boundary" \
    "Prepare-only E10 execution must ignore future live-submit evidence paths instead of importing or failing on them." \
    "scripts/final_paper_suite.sh" \
    "fail" \
    "prepare-only live-submit boundary is not visible in final_paper_suite.sh and e10_readiness_report.sh"
fi

if grep -q 'measure signing-scalar --check' "scripts/e10_readiness_report.sh" \
  && grep -q 'measure signing-scalar --check' "scripts/e10_operator_run.sh" \
  && grep -q 'measure signing-scalar --check' "scripts/e10_env_probe.sh"; then
  add_check "e10_signing_scalar_parser_gate" \
    "E10 scalar readiness must use the harness secp256k1 parser, not only a hex-shape check." \
    "scripts/e10_readiness_report.sh" \
    "pass" \
    "readiness, environment probe, and operator preflight validate GHOSTPOOL_E10_SIGNING_SCALAR through measure signing-scalar --check"
else
  add_check "e10_signing_scalar_parser_gate" \
    "E10 scalar readiness must use the harness secp256k1 parser, not only a hex-shape check." \
    "scripts/e10_readiness_report.sh" \
    "fail" \
    "one or more E10 preflight scripts do not call measure signing-scalar --check"
fi

if grep -q 'GHOSTPOOL_WITNESS_RPC.probe' "scripts/e10_readiness_report.sh" \
  && grep -q 'eth_chainId' "scripts/e10_readiness_report.sh" \
  && grep -q 'eth_blockNumber' "scripts/e10_readiness_report.sh" \
  && grep -q 'eth_getProof' "scripts/e10_readiness_report.sh" \
  && grep -q 'require_witness_rpc_probe' "scripts/e10_operator_run.sh"; then
  add_check "e10_witness_rpc_probe_gate" \
    "E10 witness RPC readiness must prove the configured endpoint responds before long E10 commands." \
    "scripts/e10_readiness_report.sh" \
    "pass" \
    "readiness and operator preflight probe eth_chainId, eth_blockNumber, and eth_getProof instead of trusting a configured URL"
else
  add_check "e10_witness_rpc_probe_gate" \
    "E10 witness RPC readiness must prove the configured endpoint responds before long E10 commands." \
    "scripts/e10_readiness_report.sh" \
    "fail" \
    "witness RPC readiness still appears to trust URL presence without an active JSON-RPC probe"
fi

if grep -Fq 'GHOSTPOOL_E10_RPC_TIMEOUT' "scripts/final_paper_suite.sh" \
  && grep -q 'e10_env_probe.sh.*--rpc-timeout' "scripts/final_paper_suite.sh" \
  && grep -q 'readiness_args=.*--rpc-timeout' "scripts/final_paper_suite.sh" \
  && grep -q 'e10_operator_run.sh .*--rpc-timeout' "scripts/final_paper_suite.sh" \
  && grep -Fq 'rpc_timeout="${GHOSTPOOL_E10_RPC_TIMEOUT:-2}"' "scripts/e10_env_probe.sh" \
  && grep -Fq 'rpc_timeout="${GHOSTPOOL_E10_RPC_TIMEOUT:-2}"' "scripts/e10_readiness_report.sh" \
  && grep -Fq 'rpc_timeout="${GHOSTPOOL_E10_RPC_TIMEOUT:-2}"' "scripts/e10_operator_run.sh"; then
  add_check "e10_rpc_timeout_launcher_gate" \
    "E10 RPC probe timeout must be controlled from the final launcher and propagated to every readiness/preflight path." \
    "scripts/final_paper_suite.sh" \
    "pass" \
    "final_paper_suite exposes GHOSTPOOL_E10_RPC_TIMEOUT/--rpc-timeout and passes it to env probe, readiness, and operator preflight/run"
else
  add_check "e10_rpc_timeout_launcher_gate" \
    "E10 RPC probe timeout must be controlled from the final launcher and propagated to every readiness/preflight path." \
    "scripts/final_paper_suite.sh" \
    "fail" \
    "top-level E10 RPC timeout control is not visibly propagated through all launcher-managed readiness paths"
fi

if grep -q 'capture end block must be a confirmed-nullifier Reth event' "crates/harness/src/main.rs" \
  && grep -q 'capture end block must be a confirmed-nullifier Reth event' "crates/harness/src/artifact.rs"; then
  add_check "e10_live_submit_confirmed_capture_end_gate" \
    "E10 live-submit source ranges must end at the confirmed-nullifier Reth event." \
    "crates/harness/src/main.rs" \
    "pass" \
    "operator preflight and normalized bundle validation reject live-submit source ranges whose capture-end block is only a plain Reth header"
else
  add_check "e10_live_submit_confirmed_capture_end_gate" \
    "E10 live-submit source ranges must end at the confirmed-nullifier Reth event." \
    "crates/harness/src/main.rs" \
    "fail" \
    "confirmed capture-end validation is not visible in both the operator input preflight and normalized artifact validation"
fi

if grep -q 'validate_reth_live_submit_evidence_as_bundle' "crates/harness/src/main.rs" \
  && grep -q 'write_artifact_bundle(tmp.path(), &manifest, &summary, &records)' "crates/harness/src/main.rs" \
  && grep -q 'no matching selected candidate' "crates/harness/src/main.rs"; then
  add_check "e10_live_submit_semantic_preflight_gate" \
    "E10 operator preflight must run normalized bundle semantics before long Reth/SP1 work." \
    "crates/harness/src/main.rs" \
    "pass" \
    "reth-live-submit evidence check builds a temporary normalized bundle and rejects cross-file semantic drift"
else
  add_check "e10_live_submit_semantic_preflight_gate" \
    "E10 operator preflight must run normalized bundle semantics before long Reth/SP1 work." \
    "crates/harness/src/main.rs" \
    "fail" \
    "reth-live-submit evidence check does not visibly run normalized bundle validation or test semantic drift rejection"
fi

if [[ -d "${suite_root}/runs" ]]; then
  run_count="$(find "${suite_root}/runs" -mindepth 1 -maxdepth 1 -type d | wc -l | tr -d ' ')"
  add_check "suite_root" \
    "A concrete final-suite-ready root must exist." \
    "${suite_root}/runs" \
    "pass" \
    "runs directory exists with ${run_count} run directories"
else
  add_check "suite_root" \
    "A concrete final-suite-ready root must exist." \
    "${suite_root}/runs" \
    "fail" \
    "runs directory is missing"
fi

if [[ -f "${suite_root}/assembly-manifest.json" ]]; then
  add_check "assembly_manifest" \
    "Suite assembly provenance must be recorded." \
    "${suite_root}/assembly-manifest.json" \
    "pass" \
    "assembly manifest exists"
else
  add_check "assembly_manifest" \
    "Suite assembly provenance must be recorded." \
    "${suite_root}/assembly-manifest.json" \
    "fail" \
    "assembly manifest is missing"
fi

env_probe_report="${suite_root}/operator/e10-environment-probe-final.json"
if [[ -f "${env_probe_report}" ]] && jq_available; then
  probe_status="$(jq -r '.status // "unknown"' "${env_probe_report}")"
  probe_scalar_redacted="$(jq -r '(.environment // {}).GHOSTPOOL_E10_SIGNING_SCALAR.value_redacted // false | tostring' "${env_probe_report}")"
  probe_candidate_count="$(jq -r '(.search // {}).candidate_count // "unknown"' "${env_probe_report}")"
  probe_reth_status="$(jq -r '(.environment // {}).GHOSTPOOL_RETH_DB.status // "missing"' "${env_probe_report}")"
  probe_rpc_status="$(jq -r '(.environment // {}).GHOSTPOOL_WITNESS_RPC.status // "missing"' "${env_probe_report}")"
  probe_scalar_status="$(jq -r '(.environment // {}).GHOSTPOOL_E10_SIGNING_SCALAR.status // "missing"' "${env_probe_report}")"
  probe_sp1_status="$(jq -r '(.environment // {}).GHOSTPOOL_SP1_ELF.status // "missing"' "${env_probe_report}")"
  probe_live_status="$(jq -r '(.environment // {}).GHOSTPOOL_LIVE_SUBMIT_EVIDENCE.status // "missing"' "${env_probe_report}")"
  probe_tool_fields="$(jq -r '(.tools // {} | (has("reth") and has("jq") and has("curl") and has("cargo"))) | tostring' "${env_probe_report}")"
  if [[ "${probe_scalar_redacted}" == "true" && "${probe_tool_fields}" == "true" && "${probe_candidate_count}" != "unknown" ]]; then
    add_check "e10_environment_probe_report" \
      "Final-suite E10 environment discovery must be recorded without leaking signing material." \
      "${env_probe_report}" \
      "pass" \
      "probe status=${probe_status}; candidates=${probe_candidate_count}; env_statuses=reth_db:${probe_reth_status},rpc:${probe_rpc_status},scalar:${probe_scalar_status},sp1:${probe_sp1_status},live_submit:${probe_live_status}"
  else
    add_check "e10_environment_probe_report" \
      "Final-suite E10 environment discovery must be recorded without leaking signing material." \
      "${env_probe_report}" \
      "fail" \
      "probe report is malformed or may expose signing material: status=${probe_status}, scalar_redacted=${probe_scalar_redacted}, tool_fields=${probe_tool_fields}, candidates=${probe_candidate_count}"
  fi
else
  add_check "e10_environment_probe_report" \
    "Final-suite E10 environment discovery must be recorded without leaking signing material." \
    "${env_probe_report}" \
    "fail" \
    "environment probe report is missing or jq is unavailable"
fi

pre_e10_package="${suite_root}/aggregate-strict-pre-e10/paper-package.json"
if [[ -f "${pre_e10_package}" ]] && jq_available; then
  pre_validation="$(jq -r '.validation_summary.all_validation_passed | tostring' "${pre_e10_package}")"
  pre_paper="$(jq -r '.validation_summary.all_paper_usable | tostring' "${pre_e10_package}")"
  pre_count="$(jq -r '.suite_summary.paper_usable_experiment_count // "unknown"' "${pre_e10_package}")"
  e10_status="$(jq -r '((.suite_summary.experiments // [])[] | select(.experiment=="E10") | .status) // "unknown"' "${pre_e10_package}")"
  missing_e1_e9="$(jq -r '[.suite_summary.experiments[] | select(.experiment != "E10" and .status != "present-paper-usable") | .experiment] | join(",")' "${pre_e10_package}")"
  if [[ "${pre_validation}" == "true" && "${pre_paper}" == "true" && "${pre_count}" == "9" && "${e10_status}" == "missing" && -z "${missing_e1_e9}" ]]; then
    add_check "pre_e10_suite" \
      "E1-E9 must be paper-usable and E10 must be the only missing experiment before real E10 production." \
      "${pre_e10_package}" \
      "pass" \
      "strict pre-E10 package admits E1-E9 and records E10 as missing"
  else
    add_check "pre_e10_suite" \
      "E1-E9 must be paper-usable and E10 must be the only missing experiment before real E10 production." \
      "${pre_e10_package}" \
      "fail" \
      "unexpected pre-E10 state: validation=${pre_validation}, paper=${pre_paper}, paper_usable_experiments=${pre_count}, E10=${e10_status}, nonusable=${missing_e1_e9:-none}"
  fi
else
  add_check "pre_e10_suite" \
    "E1-E9 must be paper-usable and E10 must be the only missing experiment before real E10 production." \
    "${pre_e10_package}" \
    "fail" \
    "pre-E10 package is missing or jq is unavailable"
fi

if [[ -f "${pre_e10_package}" ]] && jq_available; then
  e8_mixed_status="$(jq -r '
    ((.suite_summary.experiments // [])[]
      | select(.experiment=="E8")
      | (.coverage_requirements // [])[]
      | select(.requirement | contains("plaintext-DLEQ/encrypted namespace"))
      | .status) // "missing"
  ' "${pre_e10_package}")"
  e8_mixed_observed="$(jq -r '
    ((.suite_summary.experiments // [])[]
      | select(.experiment=="E8")
      | (.coverage_requirements // [])[]
      | select(.requirement | contains("plaintext-DLEQ/encrypted namespace"))
      | .observed_values // []) | join(",")
  ' "${pre_e10_package}")"
  if [[ "${e8_mixed_status}" == "pass" && "${e8_mixed_observed}" == *"plaintext-dleq-confirms-encrypted-candidate"* ]]; then
    add_check "e8_mixed_namespace_suite_evidence" \
      "The local suite must visibly demonstrate that plaintext-DLEQ and encrypted GhostPool confirmations share one nullifier namespace." \
      "${pre_e10_package}" \
      "pass" \
      "E8 mixed namespace coverage is admitted: ${e8_mixed_observed}"
  else
    add_check "e8_mixed_namespace_suite_evidence" \
      "The local suite must visibly demonstrate that plaintext-DLEQ and encrypted GhostPool confirmations share one nullifier namespace." \
      "${pre_e10_package}" \
      "fail" \
      "E8 mixed namespace coverage is missing or incomplete: status=${e8_mixed_status}, observed=${e8_mixed_observed:-none}"
  fi
else
  add_check "e8_mixed_namespace_suite_evidence" \
    "The local suite must visibly demonstrate that plaintext-DLEQ and encrypted GhostPool confirmations share one nullifier namespace." \
    "${pre_e10_package}" \
    "fail" \
    "pre-E10 package is missing or jq is unavailable"
fi

require_complete_package="${suite_root}/aggregate-strict-require-complete-missing-e10/paper-package.json"
if [[ -f "${require_complete_package}" ]] && jq_available; then
  required_present="$(jq -r '.suite_summary.all_required_present | tostring' "${require_complete_package}")"
  e10_blocker="$(jq -r '((.suite_summary.experiments // [])[] | select(.experiment=="E10") | .blocker) // ""' "${require_complete_package}")"
  if [[ "${required_present}" == "false" && "${e10_blocker}" == *"Reth canonical headers"* && "${e10_blocker}" == *"live submission evidence"* ]]; then
    add_check "fail_closed_complete_suite" \
      "Complete-suite admission must fail closed only because E10 real evidence is absent." \
      "${require_complete_package}" \
      "pass" \
      "require-complete diagnostic blocks on E10 real-Reth/operator evidence"
  else
    add_check "fail_closed_complete_suite" \
      "Complete-suite admission must fail closed only because E10 real evidence is absent." \
      "${require_complete_package}" \
      "fail" \
      "unexpected require-complete state: all_required_present=${required_present}, E10 blocker=${e10_blocker:-none}"
  fi
else
  add_check "fail_closed_complete_suite" \
    "Complete-suite admission must fail closed only because E10 real evidence is absent." \
    "${require_complete_package}" \
    "fail" \
    "require-complete diagnostic package is missing or jq is unavailable"
fi

handoff_dir="${suite_root}/operator/e10-operator-handoff"
handoff_inputs="${handoff_dir}/required-inputs.json"
handoff_checklist="${handoff_dir}/claim-boundary-checklist.md"
handoff_pack="${handoff_dir}/pack-live-submit.sh"
handoff_provenance="${handoff_dir}/compute-provenance.sh"
handoff_make_scalar="${handoff_dir}/make-disposable-scalar.sh"
handoff_readme="${handoff_dir}/README.md"
handoff_env="${handoff_dir}/env.template"
handoff_commands="${handoff_dir}/commands.sh"
if [[ -x "${handoff_pack}" && -x "${handoff_provenance}" && -x "${handoff_make_scalar}" && -x "${handoff_commands}" && -f "${handoff_inputs}" && -f "${handoff_checklist}" && -f "${handoff_readme}" && -f "${handoff_env}" && -d "${handoff_dir}/templates" ]] && jq_available; then
  handoff_required_count="$(jq -r '(.required_inputs // []) | length' "${handoff_inputs}")"
  handoff_missing_templates=0
  while IFS= read -r template_path; do
    if [[ -n "${template_path}" && ! -r "${handoff_dir}/${template_path}" ]]; then
      handoff_missing_templates=$((handoff_missing_templates + 1))
    fi
  done < <(jq -r '(.required_inputs // [])[] | .template // ""' "${handoff_inputs}")
  handoff_reth_gate_misses=0
  grep -q 'reth_db_canonical_access' "${handoff_checklist}" || handoff_reth_gate_misses=$((handoff_reth_gate_misses + 1))
  grep -q 'reth-db-check' "${handoff_readme}" || handoff_reth_gate_misses=$((handoff_reth_gate_misses + 1))
  grep -q 'canonical-header' "${handoff_env}" || handoff_reth_gate_misses=$((handoff_reth_gate_misses + 1))
  grep -q 'canonical-header' "${handoff_commands}" || handoff_reth_gate_misses=$((handoff_reth_gate_misses + 1))
  handoff_rpc_gate_misses=0
  grep -q 'eth_getProof' "${handoff_checklist}" || handoff_rpc_gate_misses=$((handoff_rpc_gate_misses + 1))
  grep -q 'eth_getProof' "${handoff_readme}" || handoff_rpc_gate_misses=$((handoff_rpc_gate_misses + 1))
  grep -q 'eth_getProof' "${handoff_env}" || handoff_rpc_gate_misses=$((handoff_rpc_gate_misses + 1))
  grep -q 'eth_getProof' "${handoff_commands}" || handoff_rpc_gate_misses=$((handoff_rpc_gate_misses + 1))
  handoff_rpc_timeout_misses=0
  grep -q 'GHOSTPOOL_E10_RPC_TIMEOUT' "${handoff_env}" || handoff_rpc_timeout_misses=$((handoff_rpc_timeout_misses + 1))
  grep -q -- '--rpc-timeout' "${handoff_commands}" || handoff_rpc_timeout_misses=$((handoff_rpc_timeout_misses + 1))
  grep -q 'GHOSTPOOL_E10_RPC_TIMEOUT' "${handoff_checklist}" || handoff_rpc_timeout_misses=$((handoff_rpc_timeout_misses + 1))
  grep -q 'GHOSTPOOL_E10_RPC_TIMEOUT' "${handoff_readme}" || handoff_rpc_timeout_misses=$((handoff_rpc_timeout_misses + 1))
  handoff_scalar_helper_misses=0
  grep -q 'measure signing-scalar' "${handoff_env}" || handoff_scalar_helper_misses=$((handoff_scalar_helper_misses + 1))
  grep -q 'measure signing-scalar' "${handoff_readme}" || handoff_scalar_helper_misses=$((handoff_scalar_helper_misses + 1))
  grep -q 'measure signing-scalar' "${handoff_make_scalar}" || handoff_scalar_helper_misses=$((handoff_scalar_helper_misses + 1))
  grep -q 'e10-signing-scalar.env' "${handoff_env}" || handoff_scalar_helper_misses=$((handoff_scalar_helper_misses + 1))
  grep -q 'e10-signing-scalar.env' "${handoff_readme}" || handoff_scalar_helper_misses=$((handoff_scalar_helper_misses + 1))
  grep -q 'e10-signing-scalar.public.json' "${handoff_make_scalar}" || handoff_scalar_helper_misses=$((handoff_scalar_helper_misses + 1))
  handoff_provenance_misses=0
  grep -q 'e10_operator_provenance.sh' "${handoff_provenance}" || handoff_provenance_misses=$((handoff_provenance_misses + 1))
  grep -q 'source-provenance.json' "${handoff_checklist}" || handoff_provenance_misses=$((handoff_provenance_misses + 1))
  grep -q 'compute-provenance.sh' "${handoff_readme}" || handoff_provenance_misses=$((handoff_provenance_misses + 1))
  grep -q 'source_json_fields' "${handoff_readme}" || handoff_provenance_misses=$((handoff_provenance_misses + 1))
  handoff_sequence_misses=0
  grep -q 'live-submit evidence is ready' "${handoff_commands}" || handoff_sequence_misses=$((handoff_sequence_misses + 1))
  grep -q 'live-submit evidence is not ready' "${handoff_commands}" || handoff_sequence_misses=$((handoff_sequence_misses + 1))
  grep -q 'Re-run this commands.sh' "${handoff_commands}" || handoff_sequence_misses=$((handoff_sequence_misses + 1))
  grep -q 'idempotent driver' "${handoff_readme}" || handoff_sequence_misses=$((handoff_sequence_misses + 1))
  if [[ "${handoff_required_count}" == "10" && "${handoff_missing_templates}" == "0" && "${handoff_reth_gate_misses}" == "0" && "${handoff_rpc_gate_misses}" == "0" && "${handoff_rpc_timeout_misses}" == "0" && "${handoff_scalar_helper_misses}" == "0" && "${handoff_provenance_misses}" == "0" && "${handoff_sequence_misses}" == "0" ]]; then
    add_check "e10_operator_handoff_bundle" \
      "E10 handoff must provide concrete operator inputs, templates, and claim-boundary guidance." \
      "${handoff_inputs}" \
      "pass" \
      "handoff bundle contains ${handoff_required_count} required input templates, the Reth canonical DB-open readiness gate, the exact eth_getProof RPC readiness gate, RPC timeout control, the reusable disposable scalar secret handoff, provenance hashing guidance, and idempotent prepare/final sequencing"
  else
    add_check "e10_operator_handoff_bundle" \
      "E10 handoff must provide concrete operator inputs, templates, and claim-boundary guidance." \
      "${handoff_inputs}" \
      "fail" \
      "unexpected handoff state: required_inputs=${handoff_required_count}, missing_templates=${handoff_missing_templates}, missing_reth_gate_mentions=${handoff_reth_gate_misses}, missing_rpc_gate_mentions=${handoff_rpc_gate_misses}, missing_rpc_timeout_mentions=${handoff_rpc_timeout_misses}, missing_scalar_helper_mentions=${handoff_scalar_helper_misses}, missing_provenance_mentions=${handoff_provenance_misses}, missing_sequence_mentions=${handoff_sequence_misses}"
  fi
else
  add_check "e10_operator_handoff_bundle" \
    "E10 handoff must provide concrete operator inputs, templates, and claim-boundary guidance." \
    "${handoff_dir}" \
    "fail" \
    "generated handoff bundle is incomplete"
fi

readiness_report="${suite_root}/operator/e10-readiness-report-final.json"
if [[ -f "${readiness_report}" ]] && jq_available; then
  readiness_status="$(jq -r '.status // "unknown"' "${readiness_report}")"
  readiness_reth_access="$(jq -r '((.checks // [])[] | select(.id=="reth_db_canonical_access") | .status) // "missing"' "${readiness_report}")"
  readiness_warnings="$(jq -r '[.checks[] | select(.status=="warn") | .id] | join(",")' "${readiness_report}")"
  unexpected_readiness_failures="$(jq -r '
    [
      .checks[] | select(.status == "fail") | .id
      | select(. as $id | [
          "GHOSTPOOL_RETH_DB",
          "GHOSTPOOL_WITNESS_RPC",
          "GHOSTPOOL_WITNESS_RPC.probe",
          "GHOSTPOOL_E10_SIGNING_SCALAR",
          "GHOSTPOOL_SP1_ELF",
          "GHOSTPOOL_LIVE_SUBMIT_EVIDENCE"
        ] | index($id) | not)
    ] | join(",")
  ' "${readiness_report}")"
  expected_readiness_failures="$(jq -r '[.checks[] | select(.status == "fail") | .id] | join(",")' "${readiness_report}")"
  if [[ "${readiness_status}" == "ready" && "${readiness_reth_access}" == "pass" ]]; then
    add_check "e10_readiness_boundary" \
      "E10 readiness may be blocked only by external real-environment inputs." \
      "${readiness_report}" \
      "pass" \
      "readiness status=ready; reth_db_canonical_access=pass; warnings=${readiness_warnings:-none}"
  elif [[ "${readiness_status}" != "ready" && -z "${unexpected_readiness_failures}" ]]; then
    add_check "e10_readiness_boundary" \
      "E10 readiness may be blocked only by external real-environment inputs." \
      "${readiness_report}" \
      "pass" \
      "readiness status=${readiness_status}; external blockers=${expected_readiness_failures:-none}; warnings=${readiness_warnings:-none}; reth_db_canonical_access=${readiness_reth_access}"
  else
    add_check "e10_readiness_boundary" \
      "E10 readiness may be blocked only by external real-environment inputs." \
      "${readiness_report}" \
      "fail" \
      "readiness status=${readiness_status}; reth_db_canonical_access=${readiness_reth_access}; unexpected failures=${unexpected_readiness_failures:-none}; warnings=${readiness_warnings:-none}"
  fi
else
  add_check "e10_readiness_boundary" \
    "E10 readiness may be blocked only by external real-environment inputs." \
    "${readiness_report}" \
    "fail" \
    "readiness report is missing or jq is unavailable"
fi

if [[ -f "${readiness_report}" ]] && jq_available; then
  readiness_input_count="$(jq -r '(.required_external_inputs // []) | length' "${readiness_report}")"
  readiness_step_ids="$(jq -r '[.next_steps[]?.id] | sort | join(",")' "${readiness_report}")"
  readiness_claim_boundary_present="$(jq -r '(.paper_claim_boundary // "" | contains("real Reth canonical-header evidence") and contains("figure rendering")) | tostring' "${readiness_report}")"
  if [[ "${readiness_input_count}" == "5" \
    && "${readiness_step_ids}" == "e10_execution,environment_probe,final_figures,operator_handoff" \
    && "${readiness_claim_boundary_present}" == "true" ]]; then
    add_check "e10_readiness_handoff_metadata" \
      "E10 readiness must expose the external inputs and execution-to-figure handoff needed for the next result-production session." \
      "${readiness_report}" \
      "pass" \
      "readiness report lists ${readiness_input_count} external inputs and next steps: ${readiness_step_ids}"
  else
    add_check "e10_readiness_handoff_metadata" \
      "E10 readiness must expose the external inputs and execution-to-figure handoff needed for the next result-production session." \
      "${readiness_report}" \
      "fail" \
      "readiness report is missing structured handoff metadata: inputs=${readiness_input_count}, steps=${readiness_step_ids:-none}, claim_boundary=${readiness_claim_boundary_present}"
  fi
else
  add_check "e10_readiness_handoff_metadata" \
    "E10 readiness must expose the external inputs and execution-to-figure handoff needed for the next result-production session." \
    "${readiness_report}" \
    "fail" \
    "readiness report is missing or jq is unavailable"
fi

final_suite_report="${suite_root}/operator/final-paper-suite-report.json"
if [[ -f "${final_suite_report}" && -f "${readiness_report}" ]] && jq_available; then
  report_schema="$(jq -r '.schema_version // 0' "${final_suite_report}")"
  report_run_status="$(jq -r '.run_status // "unknown"' "${final_suite_report}")"
  report_blocked_stage="$(jq -r '(.blocked_stage // "none") | tostring' "${final_suite_report}")"
  report_readiness_status="$(jq -r '.readiness_status // "unknown"' "${final_suite_report}")"
  report_readiness_report="$(jq -r '.readiness_report // ""' "${final_suite_report}")"
  report_suite_root_raw="$(jq -r '.suite_root // ""' "${final_suite_report}")"
  report_suite_root="$(canonical_dir "${report_suite_root_raw}")"
  expected_suite_root="$(canonical_dir "${suite_root}")"
  expected_readiness_report="$(cd "$(dirname "${readiness_report}")" && pwd -P)/$(basename "${readiness_report}")"
  report_failed_checks="$(jq -r '(.readiness_failed_checks // []) | sort | join(",")' "${final_suite_report}")"
  report_warning_checks="$(jq -r '(.readiness_warning_checks // []) | sort | join(",")' "${final_suite_report}")"
  readiness_status_for_report="$(jq -r '.status // "unknown"' "${readiness_report}")"
  readiness_failed_checks="$(jq -r '[.checks[] | select(.status=="fail") | .id] | sort | join(",")' "${readiness_report}")"
  readiness_warning_checks="$(jq -r '[.checks[] | select(.status=="warn") | .id] | sort | join(",")' "${readiness_report}")"
  report_completion_passed="$(jq -r '.completion_audit_passed // false | tostring' "${final_suite_report}")"
  report_figures_rendered="$(jq -r '.figures_rendered // false | tostring' "${final_suite_report}")"
  if [[ "${report_schema}" -ge 2 \
    && "${report_suite_root}" == "${expected_suite_root}" \
    && "${report_readiness_report}" == "${expected_readiness_report}" \
    && "${report_readiness_status}" == "${readiness_status_for_report}" \
    && "${report_failed_checks}" == "${readiness_failed_checks}" \
    && "${report_warning_checks}" == "${readiness_warning_checks}" \
    && ( ( "${readiness_status_for_report}" == "ready" && "${report_blocked_stage}" != "e10_readiness" ) \
      || ( "${readiness_status_for_report}" != "ready" && "${report_run_status}" == "blocked" && "${report_blocked_stage}" == "e10_readiness" && "${report_completion_passed}" == "false" && "${report_figures_rendered}" == "false" ) ) ]]; then
    add_check "final_suite_report_artifact" \
      "The suite root must carry a top-level final-suite report matching the current E10 readiness boundary." \
      "${final_suite_report}" \
      "pass" \
      "final-suite report matches readiness status=${readiness_status_for_report}, failed_checks=${report_failed_checks:-none}, warning_checks=${report_warning_checks:-none}"
  else
    add_check "final_suite_report_artifact" \
      "The suite root must carry a top-level final-suite report matching the current E10 readiness boundary." \
      "${final_suite_report}" \
      "fail" \
      "report mismatch: schema=${report_schema}, run_status=${report_run_status}, blocked_stage=${report_blocked_stage}, report_readiness_status=${report_readiness_status}, actual_readiness_status=${readiness_status_for_report}, report_failed=${report_failed_checks:-none}, actual_failed=${readiness_failed_checks:-none}, report_warnings=${report_warning_checks:-none}, actual_warnings=${readiness_warning_checks:-none}, report_suite_root=${report_suite_root_raw:-missing}, expected_suite_root=${expected_suite_root:-missing}, report_readiness_report=${report_readiness_report:-missing}, expected_readiness_report=${expected_readiness_report:-missing}, completion_audit_passed=${report_completion_passed}, figures_rendered=${report_figures_rendered}"
  fi
else
  add_check "final_suite_report_artifact" \
    "The suite root must carry a top-level final-suite report matching the current E10 readiness boundary." \
    "${final_suite_report}" \
    "fail" \
    "final-suite report, readiness report, or jq is missing"
fi

if [[ -f "${paper_goal_audit}" ]] && jq_available; then
  paper_status="$(jq -r '.status // "unknown"' "${paper_goal_audit}")"
  paper_failures="$(jq -r '[.checks[] | select(.status == "fail") | .id] | sort | join(",")' "${paper_goal_audit}")"
  expected_failures="e10_readiness,final_strict_suite,paper_figures"
  if [[ "${paper_status}" == "blocked" && "${paper_failures}" == "${expected_failures}" ]]; then
    add_check "full_goal_boundary" \
      "The full-goal audit must remain blocked only on real E10, final aggregate, and figures." \
      "${paper_goal_audit}" \
      "pass" \
      "full audit is blocked only on ${paper_failures}"
  else
    add_check "full_goal_boundary" \
      "The full-goal audit must remain blocked only on real E10, final aggregate, and figures." \
      "${paper_goal_audit}" \
      "fail" \
      "unexpected full audit state: status=${paper_status}, failures=${paper_failures:-none}"
  fi
else
  add_check "full_goal_boundary" \
    "The full-goal audit must remain blocked only on real E10, final aggregate, and figures." \
    "${paper_goal_audit}" \
    "fail" \
    "full-goal audit report is missing or jq is unavailable"
fi

dirty_status="$(git_clean_status)"
if [[ -z "${dirty_status}" ]]; then
  add_check "worktree_clean" \
    "Harness-structure completion evidence should be reproducible from a clean tracked worktree." \
    "git status --short --untracked-files=no" \
    "pass" \
    "tracked worktree is clean"
else
  add_check "worktree_clean" \
    "Harness-structure completion evidence should be reproducible from a clean tracked worktree." \
    "git status --short --untracked-files=no" \
    "warn" \
    "tracked worktree has changes: ${dirty_status}"
fi

overall_status="complete"
for status in "${statuses[@]}"; do
  if [[ "${status}" == "fail" ]]; then
    overall_status="blocked"
    break
  elif [[ "${status}" == "warn" && "${overall_status}" == "complete" ]]; then
    overall_status="needs-review"
  fi
done

generated_at="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
out_dir="$(dirname "${out}")"
out_base="$(basename "${out}")"
mkdir -p "${out_dir}"
tmp_out="$(mktemp "${out_dir}/.${out_base}.tmp.XXXXXX")"
trap 'rm -f "${tmp_out}"' EXIT
{
  printf '{\n'
  printf '  "schema_version": 1,\n'
  printf '  "generated_at": "%s",\n' "$(json_escape "${generated_at}")"
  printf '  "objective": "%s",\n' "$(json_escape "Complete the GhostPool paper-evaluation harness structure while leaving real E10 experiment production fail-closed.")"
  printf '  "status": "%s",\n' "$(json_escape "${overall_status}")"
  printf '  "suite_root": "%s",\n' "$(json_escape "${suite_root}")"
  printf '  "paper_goal_audit": "%s",\n' "$(json_escape "${paper_goal_audit}")"
  printf '  "remaining_full_result_work": ["real E10 operator/Reth evidence", "final strict E1-E10 aggregate", "paper figures from the final aggregate"],\n'
  printf '  "checks": [\n'
  for index in "${!ids[@]}"; do
    if [[ "${index}" -gt 0 ]]; then
      printf ',\n'
    fi
    printf '    {"id": "%s", "requirement": "%s", "evidence": "%s", "status": "%s", "detail": "%s"}' \
      "$(json_escape "${ids[$index]}")" \
      "$(json_escape "${requirements[$index]}")" \
      "$(json_escape "${evidence[$index]}")" \
      "$(json_escape "${statuses[$index]}")" \
      "$(json_escape "${details[$index]}")"
  done
  printf '\n  ]\n'
  printf '}\n'
} >"${tmp_out}"
mv -f "${tmp_out}" "${out}"
trap - EXIT

echo "harness structure completion audit written: ${out}"
echo "harness structure completion status: ${overall_status}"

if [[ "${overall_status}" == "blocked" ]]; then
  exit 1
fi
