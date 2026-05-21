#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'USAGE'
Audit whether the full GhostPool paper-evaluation goal is actually complete.

Usage:
  scripts/audit_paper_goal_completion.sh --suite-root <dir> [options]

Options:
  --suite-root <dir>       Suite root to audit.
  --final-aggregate <dir>  Final strict aggregate directory.
                            Default: <suite-root>/aggregate-strict-final.
  --figures-dir <dir>      Rendered paper figures directory.
                            Default: <final-aggregate>/paper-figures.
  --out <json>             Audit report path.
                            Default: <suite-root>/operator/paper-goal-completion-audit.json.
  -h, --help               Show this help.

The audit is intentionally fail-closed. It treats the objective as incomplete
unless the final aggregate admits all E1-E10 experiments under strict suite
admission and paper figures have been rendered from that aggregate.
USAGE
}

suite_root=""
final_aggregate=""
figures_dir=""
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
    --final-aggregate)
      require_value "$1" "${2:-}"
      final_aggregate="$2"
      shift 2
      ;;
    --figures-dir)
      require_value "$1" "${2:-}"
      figures_dir="$2"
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

if [[ -z "${final_aggregate}" ]]; then
  final_aggregate="${suite_root}/aggregate-strict-final"
fi

if [[ -z "${figures_dir}" ]]; then
  figures_dir="${final_aggregate}/paper-figures"
fi

if [[ -z "${out}" ]]; then
  out="${suite_root}/operator/paper-goal-completion-audit.json"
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
  "The implementation must follow docs/paper-evaluation-master-plan.md." \
  "docs/paper-evaluation-master-plan.md"
check_file "completion_audit_doc" \
  "The repo must retain a durable completion audit and blocker record." \
  "docs/paper-evaluation-completion-audit.md"
check_executable "harness_structure_audit" \
  "The harness-structure milestone must have a separate audit from the full paper-result gate." \
  "scripts/audit_harness_structure_completion.sh"
check_executable "assemble_final_suite" \
  "The harness must assemble E1-E9 plus refreshed E5 into a final suite root." \
  "scripts/assemble_final_suite.sh"
check_executable "e10_operator_workflow" \
  "The harness must expose the real Reth/SP1/operator E10 workflow." \
  "scripts/e10_operator_run.sh"
check_executable "e10_readiness_gate" \
  "The harness must fail closed before E10 when external inputs are absent." \
  "scripts/e10_readiness_report.sh"
check_executable "e10_environment_probe" \
  "The harness must record sanitized Reth/operator environment discovery before real E10 execution." \
  "scripts/e10_env_probe.sh"
check_executable "e10_operator_handoff" \
  "The harness must generate a concrete operator handoff bundle for the final suite root." \
  "scripts/e10_operator_handoff.sh"
check_executable "e10_live_submit_packer" \
  "The harness must package operator live-submit component records without manual JSON assembly." \
  "scripts/e10_live_submit_pack.sh"
check_executable "e10_operator_provenance_helper" \
  "The harness must compute source provenance fields from operator-supplied command and transcript files without fabricating evidence." \
  "scripts/e10_operator_provenance.sh"
check_executable "final_suite_launcher" \
  "The harness must provide one top-level final suite command." \
  "scripts/final_paper_suite.sh"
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
  "The harness must render paper figures from admitted aggregate inputs." \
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
    "A concrete suite root with run artifacts must exist." \
    "${suite_root}/runs" \
    "pass" \
    "runs directory exists with ${run_count} run directories"
else
  add_check "suite_root" \
    "A concrete suite root with run artifacts must exist." \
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
      "The concrete suite root must carry sanitized Reth/operator environment discovery." \
      "${env_probe_report}" \
      "pass" \
      "probe status=${probe_status}; candidates=${probe_candidate_count}; env_statuses=reth_db:${probe_reth_status},rpc:${probe_rpc_status},scalar:${probe_scalar_status},sp1:${probe_sp1_status},live_submit:${probe_live_status}"
  else
    add_check "e10_environment_probe_report" \
      "The concrete suite root must carry sanitized Reth/operator environment discovery." \
      "${env_probe_report}" \
      "fail" \
      "probe report is malformed or may expose signing material: status=${probe_status}, scalar_redacted=${probe_scalar_redacted}, tool_fields=${probe_tool_fields}, candidates=${probe_candidate_count}"
  fi
else
  add_check "e10_environment_probe_report" \
    "The concrete suite root must carry sanitized Reth/operator environment discovery." \
    "${env_probe_report}" \
    "fail" \
    "environment probe report is missing or jq is unavailable"
fi

handoff_dir="${suite_root}/operator/e10-operator-handoff"
handoff_inputs="${handoff_dir}/required-inputs.json"
handoff_pack="${handoff_dir}/pack-live-submit.sh"
handoff_provenance="${handoff_dir}/compute-provenance.sh"
handoff_make_scalar="${handoff_dir}/make-disposable-scalar.sh"
handoff_checklist="${handoff_dir}/claim-boundary-checklist.md"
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
      "The concrete suite root must carry operator input templates and claim-boundary guidance." \
      "${handoff_inputs}" \
      "pass" \
      "handoff bundle contains ${handoff_required_count} required input templates, a claim-boundary checklist, the Reth canonical DB-open readiness gate, the exact eth_getProof RPC readiness gate, RPC timeout control, the reusable disposable scalar secret handoff, provenance hashing guidance, and idempotent prepare/final sequencing"
  else
    add_check "e10_operator_handoff_bundle" \
      "The concrete suite root must carry operator input templates and claim-boundary guidance." \
      "${handoff_inputs}" \
      "fail" \
      "unexpected handoff template state: required_inputs=${handoff_required_count}, missing_templates=${handoff_missing_templates}, missing_reth_gate_mentions=${handoff_reth_gate_misses}, missing_rpc_gate_mentions=${handoff_rpc_gate_misses}, missing_rpc_timeout_mentions=${handoff_rpc_timeout_misses}, missing_scalar_helper_mentions=${handoff_scalar_helper_misses}, missing_provenance_mentions=${handoff_provenance_misses}, missing_sequence_mentions=${handoff_sequence_misses}"
  fi
else
  add_check "e10_operator_handoff_bundle" \
    "The concrete suite root must carry operator input templates and claim-boundary guidance." \
    "${handoff_dir}" \
    "fail" \
    "generated handoff bundle is missing required-inputs.json, templates, README, env template, claim checklist, executable commands/pack script, or jq"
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
      "E1-E9 local/calibrated evidence must be clean and paper-usable before E10." \
      "${pre_e10_package}" \
      "pass" \
      "strict pre-E10 package admits E1-E9 as paper-usable and records E10 as missing"
  else
    add_check "pre_e10_suite" \
      "E1-E9 local/calibrated evidence must be clean and paper-usable before E10." \
      "${pre_e10_package}" \
      "fail" \
      "unexpected pre-E10 state: validation=${pre_validation}, paper=${pre_paper}, paper_usable_experiments=${pre_count}, E10=${e10_status}, nonusable=${missing_e1_e9:-none}"
  fi
else
  add_check "pre_e10_suite" \
    "E1-E9 local/calibrated evidence must be clean and paper-usable before E10." \
    "${pre_e10_package}" \
    "fail" \
    "pre-E10 package is missing or jq is unavailable"
fi

readiness_report="${suite_root}/operator/e10-readiness-report-final.json"
if [[ -f "${readiness_report}" ]] && jq_available; then
  readiness_status="$(jq -r '.status // "unknown"' "${readiness_report}")"
  readiness_failures="$(jq -r '[.checks[] | select(.status=="fail") | .id] | join(",")' "${readiness_report}")"
  readiness_warnings="$(jq -r '[.checks[] | select(.status=="warn") | .id] | join(",")' "${readiness_report}")"
  readiness_reth_access="$(jq -r '((.checks // [])[] | select(.id=="reth_db_canonical_access") | .status) // "missing"' "${readiness_report}")"
  if [[ "${readiness_status}" == "ready" && "${readiness_reth_access}" == "pass" ]]; then
    add_check "e10_readiness" \
      "E10 external inputs must be ready before real Reth/operator evidence can be produced." \
      "${readiness_report}" \
      "pass" \
      "E10 readiness report is ready, Reth canonical-header DB access passed, and warnings=${readiness_warnings:-none}"
  else
    add_check "e10_readiness" \
      "E10 external inputs must be ready before real Reth/operator evidence can be produced." \
      "${readiness_report}" \
      "fail" \
      "E10 readiness status is ${readiness_status}; reth_db_canonical_access=${readiness_reth_access}; failures=${readiness_failures:-none}; warnings=${readiness_warnings:-none}"
  fi
else
  add_check "e10_readiness" \
    "E10 external inputs must be ready before real Reth/operator evidence can be produced." \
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
  readiness_failed_checks="$(jq -r '[.checks[] | select(.status=="fail") | .id] | sort | join(",")' "${readiness_report}")"
  readiness_warning_checks="$(jq -r '[.checks[] | select(.status=="warn") | .id] | sort | join(",")' "${readiness_report}")"
  report_completion_passed="$(jq -r '.completion_audit_passed // false | tostring' "${final_suite_report}")"
  report_figures_rendered="$(jq -r '.figures_rendered // false | tostring' "${final_suite_report}")"
  if [[ "${report_schema}" -ge 2 \
    && "${report_suite_root}" == "${expected_suite_root}" \
    && "${report_readiness_report}" == "${expected_readiness_report}" \
    && "${report_readiness_status}" == "${readiness_status}" \
    && "${report_failed_checks}" == "${readiness_failed_checks}" \
    && "${report_warning_checks}" == "${readiness_warning_checks}" \
    && ( ( "${readiness_status}" == "ready" && "${report_blocked_stage}" != "e10_readiness" ) \
      || ( "${readiness_status}" != "ready" && "${report_run_status}" == "blocked" && "${report_blocked_stage}" == "e10_readiness" && "${report_completion_passed}" == "false" && "${report_figures_rendered}" == "false" ) ) ]]; then
    add_check "final_suite_report_artifact" \
      "The top-level final-suite report must accurately summarize the current E10 readiness boundary." \
      "${final_suite_report}" \
      "pass" \
      "final-suite report matches readiness status=${readiness_status}, failed_checks=${report_failed_checks:-none}, warning_checks=${report_warning_checks:-none}"
  else
    add_check "final_suite_report_artifact" \
      "The top-level final-suite report must accurately summarize the current E10 readiness boundary." \
      "${final_suite_report}" \
      "fail" \
      "report mismatch: schema=${report_schema}, run_status=${report_run_status}, blocked_stage=${report_blocked_stage}, report_readiness_status=${report_readiness_status}, actual_readiness_status=${readiness_status}, report_failed=${report_failed_checks:-none}, actual_failed=${readiness_failed_checks:-none}, report_warnings=${report_warning_checks:-none}, actual_warnings=${readiness_warning_checks:-none}, report_suite_root=${report_suite_root_raw:-missing}, expected_suite_root=${expected_suite_root:-missing}, report_readiness_report=${report_readiness_report:-missing}, expected_readiness_report=${expected_readiness_report:-missing}, completion_audit_passed=${report_completion_passed}, figures_rendered=${report_figures_rendered}"
  fi
else
  add_check "final_suite_report_artifact" \
    "The top-level final-suite report must accurately summarize the current E10 readiness boundary." \
    "${final_suite_report}" \
    "fail" \
    "final-suite report, readiness report, or jq is missing"
fi

final_package="${final_aggregate}/paper-package.json"
if [[ -f "${final_package}" ]] && jq_available; then
  expected_figure_package="$(cd "$(dirname "${final_package}")" && pwd -P)/$(basename "${final_package}")"
  expected_suite_root="$(canonical_dir "${suite_root}")"
  expected_final_aggregate="$(canonical_dir "${final_aggregate}")"
  package_input_root_raw="$(jq -r '.input_root // ""' "${final_package}")"
  package_output_root_raw="$(jq -r '.output_root // ""' "${final_package}")"
  package_input_root="$(canonical_dir "${package_input_root_raw}")"
  package_output_root="$(canonical_dir "${package_output_root_raw}")"
  final_validation="$(jq -r '.validation_summary.all_validation_passed | tostring' "${final_package}")"
  final_paper="$(jq -r '.validation_summary.all_paper_usable | tostring' "${final_package}")"
  final_admission_mode="$(jq -r '.suite_summary.admission_mode // "unknown"' "${final_package}")"
  required_present="$(jq -r '.suite_summary.all_required_present | tostring' "${final_package}")"
  required_paper="$(jq -r '.suite_summary.all_required_paper_usable | tostring' "${final_package}")"
  final_count="$(jq -r '.suite_summary.paper_usable_experiment_count // "unknown"' "${final_package}")"
  e10_final_status="$(jq -r '((.suite_summary.experiments // [])[] | select(.experiment=="E10") | .status) // "unknown"' "${final_package}")"
  if [[ "${package_input_root}" == "${expected_suite_root}" && "${package_output_root}" == "${expected_final_aggregate}" && "${final_admission_mode}" == "strict" && "${final_validation}" == "true" && "${final_paper}" == "true" && "${required_present}" == "true" && "${required_paper}" == "true" && "${final_count}" == "10" && "${e10_final_status}" == "present-paper-usable" ]]; then
    add_check "final_strict_suite" \
      "The final strict aggregate must admit all E1-E10 experiments as paper-usable." \
      "${final_package}" \
      "pass" \
      "final strict aggregate belongs to the audited suite root and admits all required experiments including E10 under strict admission"
  else
    add_check "final_strict_suite" \
      "The final strict aggregate must admit all E1-E10 experiments as paper-usable." \
      "${final_package}" \
      "fail" \
      "unexpected final state: input_root=${package_input_root_raw:-missing}, output_root=${package_output_root_raw:-missing}, expected_input_root=${expected_suite_root:-missing}, expected_output_root=${expected_final_aggregate:-missing}, admission_mode=${final_admission_mode}, validation=${final_validation}, paper=${final_paper}, all_present=${required_present}, all_paper=${required_paper}, paper_usable_experiments=${final_count}, E10=${e10_final_status}"
  fi
else
  add_check "final_strict_suite" \
    "The final strict aggregate must admit all E1-E10 experiments as paper-usable." \
    "${final_package}" \
    "fail" \
    "final strict paper-package.json is missing or jq is unavailable"
fi

figures_manifest="${figures_dir}/manifest.json"
if [[ -f "${figures_manifest}" ]] && jq_available; then
  figure_count="$(jq -r '(.outputs // []) | length' "${figures_manifest}")"
  figure_aggregate_raw="$(jq -r '.aggregate_dir // ""' "${figures_manifest}")"
  figure_aggregate_dir="$(canonical_dir "${figure_aggregate_raw}")"
  figure_package="$(jq -r '.paper_package // ""' "${figures_manifest}")"
  figure_allow_incomplete="$(jq -r '.allow_incomplete // false | tostring' "${figures_manifest}")"
  figure_admission_mode="$(jq -r '.suite_summary.admission_mode // "unknown"' "${figures_manifest}")"
  figure_required_count="$(jq -r '.suite_summary.required_experiment_count // "unknown"' "${figures_manifest}")"
  figure_paper_count="$(jq -r '.suite_summary.paper_usable_experiment_count // "unknown"' "${figures_manifest}")"
  figure_required_present="$(jq -r '.suite_summary.all_required_present // false | tostring' "${figures_manifest}")"
  figure_required_paper="$(jq -r '.suite_summary.all_required_paper_usable // false | tostring' "${figures_manifest}")"
  figure_e10_status="$(jq -r '((.suite_summary.experiments // [])[] | select(.experiment=="E10") | .status) // "unknown"' "${figures_manifest}")"
  figure_missing_kinds="$(jq -r '
    ["suite_coverage", "e2_prover_latency_cdf", "e3_verifier_latency", "e3_verifier_throughput", "e4_e5_mempool_scale_prepared", "e5_modeled_queue_depth", "e7_rejection_coverage", "e8_retention_namespace", "e9_envelope_size_breakdown", "latency_p95_by_stage"] as $required
    | [.outputs[]?.kind] as $observed
    | [$required[] | select(. as $kind | ($observed | index($kind)) == null)]
    | join(",")
  ' "${figures_manifest}")"
  figure_metadata_missing_count="$(jq -r '
    [.outputs[]? | select((has("latex_label") and has("caption") and has("claim") and has("scope")) | not)]
    | length
  ' "${figures_manifest}")"
  figure_index_markdown="$(jq -r '.figure_index.markdown // ""' "${figures_manifest}")"
  figure_index_csv="$(jq -r '.figure_index.csv // ""' "${figures_manifest}")"
  figure_index_failures=0
  figure_index_problem=""
  for figure_index_path in "${figure_index_markdown}" "${figure_index_csv}"; do
    if [[ -z "${figure_index_path}" ]]; then
      figure_index_failures=$((figure_index_failures + 1))
      if [[ -z "${figure_index_problem}" ]]; then
        figure_index_problem="figure-index path is missing from manifest"
      fi
      continue
    fi
    resolved_index_path="${figure_index_path}"
    if [[ "${resolved_index_path}" != /* ]]; then
      resolved_index_path="${figures_dir}/${resolved_index_path}"
    fi
    if [[ ! -s "${resolved_index_path}" ]]; then
      figure_index_failures=$((figure_index_failures + 1))
      if [[ -z "${figure_index_problem}" ]]; then
        figure_index_problem="figure-index file is missing or empty: ${resolved_index_path}"
      fi
    fi
  done
  figure_file_failures=0
  figure_file_problem=""
  while IFS= read -r manifest_figure_path; do
    if [[ -z "${manifest_figure_path}" ]]; then
      figure_file_failures=$((figure_file_failures + 1))
      if [[ -z "${figure_file_problem}" ]]; then
        figure_file_problem="manifest output is missing path"
      fi
      continue
    fi
    figure_path="${manifest_figure_path}"
    if [[ "${figure_path}" != /* ]]; then
      figure_path="${figures_dir}/${figure_path}"
    fi
    if [[ ! -s "${figure_path}" ]]; then
      figure_file_failures=$((figure_file_failures + 1))
      if [[ -z "${figure_file_problem}" ]]; then
        figure_file_problem="figure file is missing or empty: ${figure_path}"
      fi
    elif [[ "${figure_path}" != *.svg ]]; then
      figure_file_failures=$((figure_file_failures + 1))
      if [[ -z "${figure_file_problem}" ]]; then
        figure_file_problem="figure output is not an SVG file: ${figure_path}"
      fi
    elif ! grep -q '<svg' "${figure_path}"; then
      figure_file_failures=$((figure_file_failures + 1))
      if [[ -z "${figure_file_problem}" ]]; then
        figure_file_problem="figure output does not contain an SVG root: ${figure_path}"
      fi
    fi
  done < <(jq -r '(.outputs // [])[] | .path // ""' "${figures_manifest}")
  if [[ "${figure_count}" -gt 0 && "${figure_aggregate_dir}" == "${expected_final_aggregate:-}" && "${figure_package}" == "${expected_figure_package:-${final_package}}" && "${figure_allow_incomplete}" == "false" && "${figure_admission_mode}" == "strict" && "${figure_required_count}" == "10" && "${figure_paper_count}" == "10" && "${figure_required_present}" == "true" && "${figure_required_paper}" == "true" && "${figure_e10_status}" == "present-paper-usable" && -z "${figure_missing_kinds}" && "${figure_metadata_missing_count}" == "0" && "${figure_file_failures}" -eq 0 && "${figure_index_failures}" -eq 0 ]]; then
    add_check "paper_figures" \
      "Paper figures must be rendered from the admitted final strict aggregate." \
      "${figures_manifest}" \
      "pass" \
      "rendered ${figure_count} figure outputs with caption/claim/scope metadata and figure-index files from ${figure_package}"
  else
    add_check "paper_figures" \
      "Paper figures must be rendered from the admitted final strict aggregate." \
      "${figures_manifest}" \
      "fail" \
      "unexpected figure manifest: outputs=${figure_count}, aggregate_dir=${figure_aggregate_raw:-missing}, expected_aggregate_dir=${expected_final_aggregate:-missing}, paper_package=${figure_package:-missing}, allow_incomplete=${figure_allow_incomplete}, manifest_admission_mode=${figure_admission_mode}, manifest_required_experiment_count=${figure_required_count}, manifest_paper_usable_experiment_count=${figure_paper_count}, manifest_all_required_present=${figure_required_present}, manifest_all_required_paper_usable=${figure_required_paper}, manifest_E10=${figure_e10_status}, missing_required_figure_kinds=${figure_missing_kinds:-none}, figure_metadata_missing_count=${figure_metadata_missing_count}, figure_file_failures=${figure_file_failures}${figure_file_problem:+, first_problem=${figure_file_problem}}, figure_index_failures=${figure_index_failures}${figure_index_problem:+, first_index_problem=${figure_index_problem}}"
  fi
else
  add_check "paper_figures" \
    "Paper figures must be rendered from the admitted final strict aggregate." \
    "${figures_manifest}" \
    "fail" \
    "figure manifest is missing or jq is unavailable"
fi

dirty_status="$(git_clean_status)"
if [[ -z "${dirty_status}" ]]; then
  add_check "worktree_clean" \
    "Completion evidence should be reproducible from a clean tracked worktree." \
    "git status --short --untracked-files=no" \
    "pass" \
    "tracked worktree is clean"
else
  add_check "worktree_clean" \
    "Completion evidence should be reproducible from a clean tracked worktree." \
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
  printf '  "objective": "%s",\n' "$(json_escape "Implement the full GhostPool paper-evaluation harness and experiments from docs/paper-evaluation-master-plan.md with evidence strong enough for top-tier security-conference claims.")"
  printf '  "status": "%s",\n' "$(json_escape "${overall_status}")"
  printf '  "suite_root": "%s",\n' "$(json_escape "${suite_root}")"
  printf '  "final_aggregate": "%s",\n' "$(json_escape "${final_aggregate}")"
  printf '  "figures_dir": "%s",\n' "$(json_escape "${figures_dir}")"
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

echo "paper goal completion audit written: ${out}"
echo "paper goal completion status: ${overall_status}"

if [[ "${overall_status}" == "blocked" ]]; then
  exit 1
fi
