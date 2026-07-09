#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'USAGE'
Run the final fail-closed GhostPool paper suite.

Usage:
  scripts/final_paper_suite.sh --suite-root <dir> [options]
  scripts/final_paper_suite.sh --assemble-out <dir> [options]

Required mode:
  --suite-root <dir>             Existing E1-E9 + refreshed E5 suite root.
  --assemble-out <dir>           Assemble a new suite root, then use it.

Options:
  --base-root <dir>              Base E1-E9 root used with --assemble-out.
  --e3-root <dir>                Refreshed E3 root used with --assemble-out.
  --e5-root <dir>                Refreshed E5 root used with --assemble-out.
  --physical-copy                Physically copy assembled runs instead of hardlinking.
  --preflight-only               Write the E10 readiness report and exit.
  --allow-missing-live-submit    Preflight before the live-submit transcript exists.
                                  Only valid with --preflight-only or --prepare-only.
  --prepare-only                 Run Reth header + SP1 prepare evidence into the
                                  suite root, then stop before final aggregation.
  --aggregate-out <dir>          Final strict aggregate output directory.
                                  Default: <suite-root>/aggregate-strict-final.
  --figures-out <dir>            Rendered figure output directory.
                                  Default: <aggregate-out>/paper-figures.
  --rpc-timeout <sec>            curl timeout for witness RPC readiness and
                                  operator preflight probes. Default: 2, or
                                  GHOSTPOOL_E10_RPC_TIMEOUT when set.
  --no-figures                   Skip figure rendering after final aggregation.
                                  The completion audit still runs and will
                                  block final completion on missing figures.
  -h, --help                     Show this help.

This script is fail-closed. It does not fabricate E10 evidence. A complete run
requires the same real-environment variables as scripts/e10_operator_run.sh:

  GHOSTPOOL_RETH_DB
  GHOSTPOOL_WITNESS_RPC
  GHOSTPOOL_E10_SIGNING_SCALAR
  GHOSTPOOL_LIVE_SUBMIT_EVIDENCE

GHOSTPOOL_SP1_ELF is optional when target/sp1/ghostpool-sp1-leaf exists.
Generate a disposable scalar with:

  cargo run -q -p ghostpool-harness -- measure signing-scalar --output env

Use --preflight-only --allow-missing-live-submit before the live-submit sidecar
JSON exists. Use --prepare-only only when the Reth DB, witness RPC, signing
scalar, and SP1 leaf ELF are available and the operator intentionally wants to
produce the header/prepare bundles before the live-submit import. The readiness
gate opens the configured Reth MDBX directory through the harness provider and
requires canonical-header access; a readable mdbx.dat marker is not sufficient.
Before long E10 execution, the script runs scripts/e10_operator_run.sh
--preflight-only so malformed operator live-submit evidence fails before the
header/prepare/proof path starts. After a complete run renders figures, the
script runs scripts/audit_paper_goal_completion.sh and writes the completion
checklist under <suite-root>/operator/paper-goal-completion-audit.json. The
script exits nonzero if that audit does not pass, including when --no-figures is
used for aggregate-only debugging.
USAGE
}

suite_root=""
assemble_out=""
base_root=""
e3_root=""
e5_root=""
aggregate_out=""
figures_out=""
physical_copy=0
preflight_only=0
allow_missing_live_submit=0
prepare_only=0
render_figures=1
rpc_timeout="${GHOSTPOOL_E10_RPC_TIMEOUT:-2}"

require_value() {
  local option="$1"
  local value="${2:-}"
  if [[ -z "${value}" ]]; then
    echo "${option} requires a value" >&2
    exit 2
  fi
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

canonical_existing_dir() {
  local path="$1"
  (cd "${path}" && pwd -P)
}

canonical_output_path() {
  local path="$1"
  local dir
  local base
  dir="$(dirname "${path}")"
  base="$(basename "${path}")"
  mkdir -p "${dir}"
  printf '%s/%s\n' "$(canonical_existing_dir "${dir}")" "${base}"
}

absolute_path_without_create() {
  local path="$1"
  if [[ "${path}" == /* ]]; then
    printf '%s\n' "${path}"
  else
    printf '%s/%s\n' "$(pwd -P)" "${path}"
  fi
}

json_field_or_default() {
  local path="$1"
  local field="$2"
  local default="$3"
  if command -v jq >/dev/null 2>&1 && [[ -f "${path}" ]]; then
    jq -r --arg field "${field}" --arg default "${default}" '.[$field] // $default' "${path}"
  else
    printf '%s\n' "${default}"
  fi
}

readiness_check_ids_by_status() {
  local status="$1"
  if command -v jq >/dev/null 2>&1 && [[ -f "${readiness_out}" ]]; then
    jq -c --arg status "${status}" '[.checks[]? | select(.status == $status) | .id]' "${readiness_out}"
  else
    printf '[]\n'
  fi
}

write_final_suite_report() {
  local run_status="$1"
  local blocked_stage="$2"
  local report_exit_status="$3"
  local report_aggregate_out="${aggregate_out:-${suite_root}/aggregate-strict-final}"
  local report_figures_out="${figures_out:-${report_aggregate_out}/paper-figures}"
  local report_completion_audit="${completion_audit:-${operator_dir}/paper-goal-completion-audit.json}"
  local report_completion_audit_status="${completion_audit_status:-not-run}"
  local report_completion_audit_passed="${completion_audit_passed_json:-false}"
  local report_figures_rendered="${figures_rendered_json:-false}"
  local report_readiness_status
  local report_readiness_passed=false
  local report_readiness_failed_checks
  local report_readiness_warning_checks
  local completed_at
  local completion_report
  local completion_report_base
  local completion_report_tmp

  report_aggregate_out="$(absolute_path_without_create "${report_aggregate_out}")"
  report_figures_out="$(absolute_path_without_create "${report_figures_out}")"
  report_completion_audit="$(absolute_path_without_create "${report_completion_audit}")"
  report_readiness_status="$(json_field_or_default "${readiness_out}" "status" "not-run")"
  if [[ "${report_readiness_status}" == "ready" ]]; then
    report_readiness_passed=true
  fi
  report_readiness_failed_checks="$(readiness_check_ids_by_status fail)"
  report_readiness_warning_checks="$(readiness_check_ids_by_status warn)"

  completed_at="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  completion_report="${operator_dir}/final-paper-suite-report.json"
  completion_report_base="$(basename "${completion_report}")"
  completion_report_tmp="$(mktemp "${operator_dir}/.${completion_report_base}.tmp.XXXXXX")"
  {
    printf '{\n'
    printf '  "schema_version": 2,\n'
    printf '  "completed_at": "%s",\n' "$(json_escape "${completed_at}")"
    printf '  "run_status": "%s",\n' "$(json_escape "${run_status}")"
    if [[ -n "${blocked_stage}" ]]; then
      printf '  "blocked_stage": "%s",\n' "$(json_escape "${blocked_stage}")"
    else
      printf '  "blocked_stage": null,\n'
    fi
    printf '  "exit_status": %s,\n' "${report_exit_status}"
    printf '  "suite_root": "%s",\n' "$(json_escape "${suite_root}")"
    printf '  "readiness_report": "%s",\n' "$(json_escape "${readiness_out}")"
    printf '  "readiness_status": "%s",\n' "$(json_escape "${report_readiness_status}")"
    printf '  "readiness_passed": %s,\n' "${report_readiness_passed}"
    printf '  "readiness_failed_checks": %s,\n' "${report_readiness_failed_checks}"
    printf '  "readiness_warning_checks": %s,\n' "${report_readiness_warning_checks}"
    printf '  "aggregate_out": "%s",\n' "$(json_escape "${report_aggregate_out}")"
    printf '  "figures_out": "%s",\n' "$(json_escape "${report_figures_out}")"
    printf '  "figures_rendered": %s,\n' "${report_figures_rendered}"
    printf '  "completion_audit": "%s",\n' "$(json_escape "${report_completion_audit}")"
    printf '  "completion_audit_status": "%s",\n' "$(json_escape "${report_completion_audit_status}")"
    printf '  "completion_audit_passed": %s\n' "${report_completion_audit_passed}"
    printf '}\n'
  } >"${completion_report_tmp}"
  mv -f "${completion_report_tmp}" "${completion_report}"
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --suite-root)
      require_value "$1" "${2:-}"
      suite_root="$2"
      shift 2
      ;;
    --assemble-out)
      require_value "$1" "${2:-}"
      assemble_out="$2"
      shift 2
      ;;
    --base-root)
      require_value "$1" "${2:-}"
      base_root="$2"
      shift 2
      ;;
    --e3-root)
      require_value "$1" "${2:-}"
      e3_root="$2"
      shift 2
      ;;
    --e5-root)
      require_value "$1" "${2:-}"
      e5_root="$2"
      shift 2
      ;;
    --physical-copy)
      physical_copy=1
      shift
      ;;
    --preflight-only)
      preflight_only=1
      shift
      ;;
    --allow-missing-live-submit)
      allow_missing_live_submit=1
      shift
      ;;
    --prepare-only)
      prepare_only=1
      shift
      ;;
    --aggregate-out)
      require_value "$1" "${2:-}"
      aggregate_out="$2"
      shift 2
      ;;
    --figures-out)
      require_value "$1" "${2:-}"
      figures_out="$2"
      shift 2
      ;;
    --rpc-timeout)
      require_value "$1" "${2:-}"
      rpc_timeout="$2"
      shift 2
      ;;
    --no-figures)
      render_figures=0
      shift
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

if [[ -n "${suite_root}" && -n "${assemble_out}" ]]; then
  echo "--suite-root and --assemble-out are mutually exclusive" >&2
  exit 2
fi

if [[ -z "${suite_root}" && -z "${assemble_out}" ]]; then
  echo "one of --suite-root or --assemble-out is required" >&2
  usage >&2
  exit 2
fi

if [[ "${allow_missing_live_submit}" -eq 1 && "${preflight_only}" -eq 0 && "${prepare_only}" -eq 0 ]]; then
  echo "--allow-missing-live-submit is only valid with --preflight-only or --prepare-only" >&2
  exit 2
fi

if [[ "${preflight_only}" -eq 1 && "${prepare_only}" -eq 1 ]]; then
  echo "--preflight-only and --prepare-only are mutually exclusive" >&2
  exit 2
fi

if [[ ! "${rpc_timeout}" =~ ^[0-9]+$ || "${rpc_timeout}" == "0" ]]; then
  echo "--rpc-timeout must be a positive integer: ${rpc_timeout}" >&2
  exit 2
fi

if [[ ! -x "scripts/e10_readiness_report.sh" ]]; then
  echo "missing executable scripts/e10_readiness_report.sh" >&2
  exit 2
fi

if [[ ! -x "scripts/e10_env_probe.sh" ]]; then
  echo "missing executable scripts/e10_env_probe.sh" >&2
  exit 2
fi

if [[ ! -x "scripts/e10_operator_run.sh" ]]; then
  echo "missing executable scripts/e10_operator_run.sh" >&2
  exit 2
fi

if [[ -n "${assemble_out}" ]]; then
  assemble_args=(--out "${assemble_out}" --aggregate)
  if [[ -n "${base_root}" ]]; then
    assemble_args+=(--base-root "${base_root}")
  fi
  if [[ -n "${e3_root}" ]]; then
    assemble_args+=(--e3-root "${e3_root}")
  fi
  if [[ -n "${e5_root}" ]]; then
    assemble_args+=(--e5-root "${e5_root}")
  fi
  if [[ "${physical_copy}" -eq 1 ]]; then
    assemble_args+=(--physical-copy)
  fi
  scripts/assemble_final_suite.sh "${assemble_args[@]}"
  suite_root="${assemble_out}"
fi

if [[ ! -d "${suite_root}/runs" ]]; then
  echo "suite root must contain runs/: ${suite_root}" >&2
  exit 2
fi

suite_root="$(canonical_existing_dir "${suite_root}")"
operator_dir="${suite_root}/operator"
mkdir -p "${operator_dir}"

env_probe_out="${operator_dir}/e10-environment-probe-final.json"
if ! scripts/e10_env_probe.sh --suite-root "${suite_root}" --out "${env_probe_out}" --rpc-timeout "${rpc_timeout}"; then
  echo "E10 environment probe is blocked; readiness gate will report required fixes."
fi

readiness_out="${operator_dir}/e10-readiness-report-final.json"
readiness_args=(--suite-root "${suite_root}" --out "${readiness_out}" --rpc-timeout "${rpc_timeout}")
if [[ "${allow_missing_live_submit}" -eq 1 || "${prepare_only}" -eq 1 ]]; then
  readiness_args+=(--allow-missing-live-submit)
fi

readiness_status=0
if scripts/e10_readiness_report.sh "${readiness_args[@]}"; then
  readiness_status=0
else
  readiness_status=$?
fi

if [[ "${readiness_status}" -ne 0 ]]; then
  completion_audit="${operator_dir}/paper-goal-completion-audit.json"
  completion_audit_status="not-run"
  completion_audit_passed_json=false
  figures_rendered_json=false
  write_final_suite_report "blocked" "e10_readiness" "${readiness_status}"
  echo "final paper suite blocked at E10 readiness: ${readiness_out}" >&2
  echo "completion report: ${operator_dir}/final-paper-suite-report.json" >&2
  exit "${readiness_status}"
fi

if [[ "${preflight_only}" -eq 1 ]]; then
  echo "running E10 operator preflight..."
  if [[ "${allow_missing_live_submit}" -eq 1 && ( -z "${GHOSTPOOL_LIVE_SUBMIT_EVIDENCE:-}" || ! -r "${GHOSTPOOL_LIVE_SUBMIT_EVIDENCE}" ) ]]; then
    GHOSTPOOL_LIVE_SUBMIT_EVIDENCE="" \
      GHOSTPOOL_E10_SUITE_ROOT="${suite_root}" \
      scripts/e10_operator_run.sh --preflight-only --rpc-timeout "${rpc_timeout}"
  else
    GHOSTPOOL_E10_SUITE_ROOT="${suite_root}" \
      scripts/e10_operator_run.sh --preflight-only --rpc-timeout "${rpc_timeout}"
  fi
  echo "final suite preflight report: ${readiness_out}"
  exit 0
fi

if [[ "${prepare_only}" -eq 1 ]]; then
  echo "running E10 operator preflight..."
  # Prepare-only deliberately skips live-submit import even if env.template
  # predeclares the future patched evidence path.
  GHOSTPOOL_E10_ROOT="${suite_root}" \
    GHOSTPOOL_E10_SUITE_ROOT="" \
    GHOSTPOOL_LIVE_SUBMIT_EVIDENCE="" \
    scripts/e10_operator_run.sh --preflight-only --rpc-timeout "${rpc_timeout}"
  echo "running E10 header/SP1 prepare path without final aggregation..."
  GHOSTPOOL_E10_ROOT="${suite_root}" \
    GHOSTPOOL_E10_SUITE_ROOT="" \
    GHOSTPOOL_LIVE_SUBMIT_EVIDENCE="" \
    scripts/e10_operator_run.sh --rpc-timeout "${rpc_timeout}"
  echo "E10 prepare-only outputs written under: ${suite_root}"
  echo "Final aggregation is intentionally skipped until live-submit evidence exists."
  exit 0
fi

if [[ -z "${aggregate_out}" ]]; then
  aggregate_out="${suite_root}/aggregate-strict-final"
fi
aggregate_out="$(canonical_output_path "${aggregate_out}")"

if [[ -z "${figures_out}" ]]; then
  figures_out="${aggregate_out}/paper-figures"
fi
figures_out="$(canonical_output_path "${figures_out}")"

echo "running E10 operator preflight..."
GHOSTPOOL_E10_SUITE_ROOT="${suite_root}" \
  GHOSTPOOL_E10_SUITE_OUT="${aggregate_out}" \
  scripts/e10_operator_run.sh --preflight-only --rpc-timeout "${rpc_timeout}"

echo "running complete E10 workflow and final strict aggregate..."
GHOSTPOOL_E10_SUITE_ROOT="${suite_root}" \
  GHOSTPOOL_E10_SUITE_OUT="${aggregate_out}" \
  scripts/e10_operator_run.sh --rpc-timeout "${rpc_timeout}"

if [[ "${render_figures}" -eq 1 ]]; then
  python3 scripts/render_paper_figures.py "${aggregate_out}" --out "${figures_out}"
fi

completion_audit="${operator_dir}/paper-goal-completion-audit.json"
audit_status=0
if scripts/audit_paper_goal_completion.sh \
  --suite-root "${suite_root}" \
  --final-aggregate "${aggregate_out}" \
  --figures-dir "${figures_out}" \
  --out "${completion_audit}"; then
  completion_audit_passed_json=true
else
  audit_status=$?
  completion_audit_passed_json=false
fi

completion_audit_status="unknown"
if command -v jq >/dev/null 2>&1 && [[ -f "${completion_audit}" ]]; then
  completion_audit_status="$(jq -r '.status // "unknown"' "${completion_audit}")"
fi

if [[ "${audit_status}" -ne 0 ]]; then
  echo "final paper suite audit did not pass: ${completion_audit_status}" >&2
fi

if [[ "${render_figures}" -eq 1 ]]; then
  figures_rendered_json=true
else
  figures_rendered_json=false
fi
if [[ "${audit_status}" -eq 0 ]]; then
  write_final_suite_report "complete" "" 0
else
  write_final_suite_report "blocked" "completion_audit" "${audit_status}"
fi

echo "final strict aggregate: ${aggregate_out}"
if [[ "${render_figures}" -eq 1 ]]; then
  echo "paper figures: ${figures_out}"
fi
echo "completion report: ${operator_dir}/final-paper-suite-report.json"

if [[ "${audit_status}" -ne 0 ]]; then
  exit "${audit_status}"
fi
