#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'USAGE'
Run the focused verification gate for the GhostPool paper-evaluation harness milestone.

Usage:
  scripts/verify_harness_structure.sh [--suite-root <dir>]

Options:
  --suite-root <dir>  Final-suite-ready root to audit.
                      Default: target/eval/final-suite-official-e3-s1000-890914d-20260521
  -h, --help          Show this help.

This launcher verifies the harness structure only. It expects the full paper
goal audit to remain blocked until real E10 Reth/operator evidence, final strict
aggregation, and paper figures exist.
USAGE
}

suite_root="${GHOSTPOOL_HARNESS_SUITE_ROOT:-target/eval/final-suite-official-e3-s1000-890914d-20260521}"
paper_goal_audit=""
harness_audit=""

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

paper_goal_audit="${suite_root}/operator/paper-goal-completion-audit.json"
harness_audit="${suite_root}/operator/harness-structure-completion-audit.json"

run() {
  echo "+ $*"
  "$@"
}

require_command() {
  local command="$1"
  if ! command -v "${command}" >/dev/null 2>&1; then
    echo "required command not found: ${command}" >&2
    exit 2
  fi
}

require_command cargo
require_command git
require_command jq
require_command python3

required_tests=(
  "tests::aggregate_suite_accepts_complete_e4_fixture_matrix"
  "tests::aggregate_suite_requires_e5_modeled_matrix_and_replay_anchor_metadata"
  "tests::aggregate_suite_audits_e5_calibration_source_files"
  "tests::aggregate_suite_requires_full_e8_retention_reorg_matrix"
  "tests::aggregate_suite_requires_e10_reth_live_submission_package"
  "tests::aggregate_suite_strict_e10_requires_sp1_prepare_tier"
  "tests::aggregate_suite_rejects_e10_without_shared_reth_anchor"
  "tests::aggregate_suite_rejects_e10_without_shared_chain_domain"
  "tests::aggregate_suite_rejects_e10_without_shared_tx_lineage"
  "tests::aggregate_suite_does_not_promote_dirty_runs_to_paper_usable"
  "tests::aggregate_keeps_dirty_runs_out_of_paper_usable_outputs"
)

tmp_files=()
tmp_dirs=()
cleanup() {
  rm -f "${tmp_files[@]}"
  rm -rf "${tmp_dirs[@]}"
}
test_list="$(mktemp)"
tmp_files+=("${test_list}")
trap cleanup EXIT

echo "+ cargo test -p ghostpool-harness -- --list"
cargo test -p ghostpool-harness -- --list >"${test_list}"
for test_name in "${required_tests[@]}"; do
  if ! grep -Fxq "${test_name}: test" "${test_list}"; then
    echo "required focused harness test is missing from cargo test -- --list: ${test_name}" >&2
    exit 1
  fi
done

run cargo fmt --all -- --check
run cargo test -p ghostpool-harness aggregate_suite
run cargo test -p ghostpool-harness dirty_runs
run bash -n scripts/audit_paper_goal_completion.sh
run bash -n scripts/audit_harness_structure_completion.sh
run bash -n scripts/e10_operator_provenance.sh
run bash -n scripts/e10_operator_handoff.sh
run bash -n scripts/final_paper_suite.sh
run git diff --check

final_suite_report="${suite_root}/operator/final-paper-suite-report.json"
final_suite_blocked_output="$(mktemp)"
tmp_files+=("${final_suite_blocked_output}")
echo "+ env -u GHOSTPOOL_RETH_DB -u GHOSTPOOL_WITNESS_RPC -u GHOSTPOOL_E10_SIGNING_SCALAR -u GHOSTPOOL_LIVE_SUBMIT_EVIDENCE scripts/final_paper_suite.sh --suite-root ${suite_root} --preflight-only --allow-missing-live-submit --rpc-timeout 1"
set +e
env \
  -u GHOSTPOOL_RETH_DB \
  -u GHOSTPOOL_WITNESS_RPC \
  -u GHOSTPOOL_E10_SIGNING_SCALAR \
  -u GHOSTPOOL_LIVE_SUBMIT_EVIDENCE \
  scripts/final_paper_suite.sh \
    --suite-root "${suite_root}" \
    --preflight-only \
    --allow-missing-live-submit \
    --rpc-timeout 1 >"${final_suite_blocked_output}" 2>&1
final_suite_blocked_status=$?
set -e
if [[ "${final_suite_blocked_status}" -eq 0 ]]; then
  echo "final suite launcher unexpectedly passed with missing E10 inputs" >&2
  cat "${final_suite_blocked_output}" >&2
  exit 1
fi
if [[ ! -s "${final_suite_report}" ]]; then
  echo "final suite launcher did not write the blocked-readiness report: ${final_suite_report}" >&2
  cat "${final_suite_blocked_output}" >&2
  exit 1
fi
if ! jq -e '
  (.schema_version == 2)
  and (.run_status == "blocked")
  and (.blocked_stage == "e10_readiness")
  and (.readiness_status == "blocked")
  and (.readiness_passed == false)
  and ((.readiness_failed_checks // []) | index("GHOSTPOOL_RETH_DB") != null)
  and ((.readiness_failed_checks // []) | index("GHOSTPOOL_WITNESS_RPC") != null)
  and ((.readiness_failed_checks // []) | index("GHOSTPOOL_E10_SIGNING_SCALAR") != null)
  and ((.readiness_warning_checks // []) | index("reth_db_canonical_access") != null)
  and (.completion_audit_passed == false)
  and (.figures_rendered == false)
  and ((.readiness_report // "") | endswith("/operator/e10-readiness-report-final.json"))
  and ((.aggregate_out // "") | endswith("/aggregate-strict-final"))
  and ((.figures_out // "") | endswith("/aggregate-strict-final/paper-figures"))
' "${final_suite_report}" >/dev/null; then
  echo "final suite blocked-readiness report is malformed: ${final_suite_report}" >&2
  cat "${final_suite_report}" >&2
  cat "${final_suite_blocked_output}" >&2
  exit 1
fi

handoff_tmp="$(mktemp -d)"
tmp_dirs+=("${handoff_tmp}")
run scripts/e10_operator_handoff.sh \
  --suite-root "${suite_root}" \
  --out "${handoff_tmp}/e10-operator-handoff" \
  --sp1-elf "target/sp1/ghostpool-sp1-leaf"
run bash -n "${handoff_tmp}/e10-operator-handoff/commands.sh"
run bash -n "${handoff_tmp}/e10-operator-handoff/make-disposable-scalar.sh"
run bash -n "${handoff_tmp}/e10-operator-handoff/compute-provenance.sh"
run bash -n "${handoff_tmp}/e10-operator-handoff/pack-live-submit.sh"
if ! jq -e '
  ((.required_operator_inputs // []) | length == 10)
  and ((.final_commands // []) | length == 7)
  and ((.files // {}) | has("make_disposable_scalar"))
  and ((.files // {}) | has("signing_scalar_env"))
  and ((.files // {}) | has("signing_scalar_public"))
  and ((.claim_boundary // "") | contains("real operator evidence"))
' "${handoff_tmp}/e10-operator-handoff/handoff-manifest.json" >/dev/null; then
  echo "generated E10 operator handoff manifest is missing required command/input metadata" >&2
  cat "${handoff_tmp}/e10-operator-handoff/handoff-manifest.json" >&2
  exit 1
fi
for handoff_required_text in \
  "live-submit evidence is ready" \
  "live-submit evidence is not ready" \
  "Re-run this commands.sh" \
  "idempotent driver" \
  "make-disposable-scalar.sh" \
  "e10-signing-scalar.env" \
  "eth_getProof" \
  "reth_db_canonical_access"; do
  if ! grep -R -q "${handoff_required_text}" "${handoff_tmp}/e10-operator-handoff"; then
    echo "generated E10 operator handoff is missing required text: ${handoff_required_text}" >&2
    exit 1
  fi
done
scalar_suite_tmp="${handoff_tmp}/scalar-suite"
run env GHOSTPOOL_E10_SUITE_ROOT="${scalar_suite_tmp}" "${handoff_tmp}/e10-operator-handoff/make-disposable-scalar.sh"
scalar_env_path="${scalar_suite_tmp}/operator/secrets/e10-signing-scalar.env"
scalar_public_path="${scalar_suite_tmp}/operator/secrets/e10-signing-scalar.public.json"
if [[ ! -s "${scalar_env_path}" ]] || ! grep -q '^export GHOSTPOOL_E10_SIGNING_SCALAR=' "${scalar_env_path}"; then
  echo "generated disposable scalar env file is missing or malformed: ${scalar_env_path}" >&2
  exit 1
fi
if ! jq -e '
  (has("scalar") | not)
  and (.ethereum_address | test("^0x[0-9a-fA-F]{40}$"))
  and (.status == "pass")
' "${scalar_public_path}" >/dev/null; then
  echo "generated disposable scalar public metadata is malformed or leaks the scalar: ${scalar_public_path}" >&2
  cat "${scalar_public_path}" >&2
  exit 1
fi

provenance_tmp="$(mktemp -d)"
tmp_dirs+=("${provenance_tmp}")
mkdir -p "${provenance_tmp}/transcript" "${provenance_tmp}/reth-db"
printf '%s\n' 'ghostpool operator command --redacted' >"${provenance_tmp}/operator-command.txt"
printf '%s\n' '{"method":"eth_getProof","params":"redacted"}' >"${provenance_tmp}/transcript/rpc.jsonl"
printf '%s\n' 'fake mdbx marker for provenance helper smoke' >"${provenance_tmp}/reth-db/mdbx.dat"
run scripts/e10_operator_provenance.sh \
  --command-file "${provenance_tmp}/operator-command.txt" \
  --transcript "${provenance_tmp}/transcript" \
  --reth-db "${provenance_tmp}/reth-db" \
  --witness-rpc "http://user:secret@127.0.0.1:8545/path?token=redacted" \
  --submission-endpoint "local-sidecar://operator-submit" \
  --out "${provenance_tmp}/source-provenance.json"
if ! jq -e '
  (.source_json_fields.source_command_hash | test("^0x[0-9a-f]{64}$"))
  and (.source_json_fields.operator_transcript_hash | test("^0x[0-9a-f]{64}$"))
  and (.source_json_fields.witness_rpc_fingerprint | contains("secret") | not)
  and (.source_json_fields.witness_rpc_fingerprint | contains("token") | not)
  and (.inputs.transcript_kind == "directory-manifest")
' "${provenance_tmp}/source-provenance.json" >/dev/null; then
  echo "E10 operator provenance smoke output is malformed or leaks endpoint secrets" >&2
  cat "${provenance_tmp}/source-provenance.json" >&2
  exit 1
fi

pre_e10_aggregate="${suite_root}/aggregate-strict-pre-e10"
diagnostic_figures="${pre_e10_aggregate}/diagnostic-paper-figures"
diagnostic_manifest="${diagnostic_figures}/manifest.json"
run python3 scripts/render_paper_figures.py "${pre_e10_aggregate}" --out "${diagnostic_figures}" --allow-incomplete
diagnostic_allow_incomplete="$(jq -r '.allow_incomplete // false | tostring' "${diagnostic_manifest}")"
diagnostic_figure_count="$(jq -r '(.outputs // []) | length' "${diagnostic_manifest}")"
if [[ "${diagnostic_allow_incomplete}" != "true" || "${diagnostic_figure_count}" -le 0 ]]; then
  echo "diagnostic figure manifest is not an explicit nonempty incomplete-suite smoke render: ${diagnostic_manifest}" >&2
  exit 1
fi
if ! jq -e '
  [.outputs[]? | select((has("latex_label") and has("caption") and has("claim") and has("scope")) | not)]
  | length == 0
' "${diagnostic_manifest}" >/dev/null; then
  echo "diagnostic figure outputs are missing paper-facing label/caption/claim/scope metadata" >&2
  exit 1
fi
for figure_index_path in \
  "$(jq -r '.figure_index.markdown // ""' "${diagnostic_manifest}")" \
  "$(jq -r '.figure_index.csv // ""' "${diagnostic_manifest}")"; do
  if [[ -z "${figure_index_path}" ]]; then
    echo "diagnostic figure manifest is missing figure-index paths" >&2
    exit 1
  fi
  if [[ "${figure_index_path}" != /* ]]; then
    figure_index_path="${diagnostic_figures}/${figure_index_path}"
  fi
  if [[ ! -s "${figure_index_path}" ]]; then
    echo "diagnostic figure index is missing or empty: ${figure_index_path}" >&2
    exit 1
  fi
done
for required_figure_kind in \
  suite_coverage \
  e2_prover_latency_cdf \
  e3_verifier_latency \
  e3_verifier_throughput \
  e4_e5_mempool_scale_prepared \
  e5_modeled_queue_depth \
  e7_rejection_coverage \
  e8_retention_namespace \
  e9_envelope_size_breakdown \
  latency_p95_by_stage; do
  required_figure_count="$(jq -r --arg kind "${required_figure_kind}" '[.outputs[]? | select(.kind == $kind)] | length' "${diagnostic_manifest}")"
  if [[ "${required_figure_count}" -ne 1 ]]; then
    echo "diagnostic figures do not include required figure kind: ${required_figure_kind}" >&2
    exit 1
  fi
done
while IFS= read -r figure_path; do
  if [[ ! -s "${figure_path}" ]]; then
    echo "diagnostic figure output is missing or empty: ${figure_path}" >&2
    exit 1
  fi
  if ! grep -q '<svg' "${figure_path}"; then
    echo "diagnostic figure output does not contain an SVG root: ${figure_path}" >&2
    exit 1
  fi
done < <(jq -r '(.outputs // [])[] | .path // ""' "${diagnostic_manifest}")

figure_fail_output="$(mktemp)"
tmp_files+=("${figure_fail_output}")
echo "+ python3 scripts/render_paper_figures.py ${pre_e10_aggregate} --out ${diagnostic_figures}/should-not-render"
set +e
python3 scripts/render_paper_figures.py "${pre_e10_aggregate}" --out "${diagnostic_figures}/should-not-render" >"${figure_fail_output}" 2>&1
figure_default_status=$?
set -e
if [[ "${figure_default_status}" -eq 0 ]]; then
  echo "figure renderer accepted incomplete suite without --allow-incomplete" >&2
  exit 1
fi
if ! grep -q 'paper figures require a complete strict suite package' "${figure_fail_output}"; then
  echo "figure renderer failed without the expected incomplete-suite diagnostic" >&2
  cat "${figure_fail_output}" >&2
  exit 1
fi

paper_goal_args=(--suite-root "${suite_root}")
if [[ -d "${suite_root}/aggregate-strict-require-complete-missing-e10-abs" ]]; then
  paper_goal_args+=(--final-aggregate "${suite_root}/aggregate-strict-require-complete-missing-e10-abs")
elif [[ -d "${suite_root}/aggregate-strict-require-complete-missing-e10" ]]; then
  paper_goal_args+=(--final-aggregate "${suite_root}/aggregate-strict-require-complete-missing-e10")
fi
if [[ -d "${suite_root}/diagnostic-paper-figures-missing-e10" ]]; then
  paper_goal_args+=(--figures-dir "${suite_root}/diagnostic-paper-figures-missing-e10")
else
  paper_goal_args+=(--figures-dir "${diagnostic_figures}")
fi

echo "+ bash scripts/audit_paper_goal_completion.sh ${paper_goal_args[*]}"
set +e
bash scripts/audit_paper_goal_completion.sh "${paper_goal_args[@]}"
paper_goal_status=$?
set -e
if [[ "${paper_goal_status}" -ne 0 && "${paper_goal_status}" -ne 1 ]]; then
  echo "paper-goal audit exited with unexpected status ${paper_goal_status}" >&2
  exit "${paper_goal_status}"
fi
paper_goal_report_status="$(jq -r '.status // "missing"' "${paper_goal_audit}")"
if [[ "${paper_goal_report_status}" != "blocked" && "${paper_goal_report_status}" != "complete" ]]; then
  echo "paper-goal audit wrote unexpected report status: ${paper_goal_report_status}" >&2
  exit 1
fi

run bash scripts/audit_harness_structure_completion.sh --suite-root "${suite_root}"
harness_report_status="$(jq -r '.status // "missing"' "${harness_audit}")"
if [[ "${harness_report_status}" != "complete" ]]; then
  echo "harness-structure audit did not complete: ${harness_report_status}" >&2
  exit 1
fi
