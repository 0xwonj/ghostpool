#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'USAGE'
Compose and preflight an E10 operator live-submit evidence JSON.

Usage:
  scripts/e10_live_submit_pack.sh --source <json> --users <json|jsonl> \
    --steps <json|jsonl> --events <json|jsonl> --txs <json|jsonl> \
    --witnesses <json|jsonl> --replay-inputs <json|jsonl> \
    --filtering <json|jsonl> --inclusion-candidates <json|jsonl> \
    --inclusions <json|jsonl> --out <json> [options]

Required inputs:
  --source <json>                 source attestation object.
  --users <json|jsonl>            manifest user rows.
  --steps <json|jsonl>            required operator latency steps.
  --events <json|jsonl>           canonical Reth event rows.
  --txs <json|jsonl>              prepared/submitted transaction rows.
  --witnesses <json|jsonl>        exact-block witness rows.
  --replay-inputs <json|jsonl>    replay-input rows.
  --filtering <json|jsonl>        filtering/confirmation rows.
  --inclusion-candidates <json|jsonl>
  --inclusions <json|jsonl>
  --out <json>                    raw composed evidence JSON.

Optional record arrays:
  --account-state <json|jsonl>
  --blocks <json|jsonl>
  --workload-events <json|jsonl>
  --openings <json|jsonl>
  --opened-payload-diagnostics <json|jsonl>
  --errors <json|jsonl>
  --pool-metrics <json|jsonl>
  --projection-links <json|jsonl>
  --scheduler <json|jsonl>
  --verifier-queue <json|jsonl>

Other options:
  --workload <label>              Optional workload label.
  --patched-out <json>            Patched output with evidence_records_hash.
                                  Default: <out>.patched.json.
  --chain-id <id>                 Expected chain id. Default: GHOSTPOOL_E10_CHAIN_ID or 31337.
  --tx-source <label>             Optional exact tx_source expectation.
  --features <features>           Cargo features. Default: GHOSTPOOL_E10_FEATURES or reth.
  --compose-only                  Only write --out; skip harness preflight/hash checks.
  -h, --help                      Show this help.

Inputs may be JSON arrays or JSONL files. The script does not create evidence;
it only packages operator-produced rows, runs the checked-in harness preflight,
patches source.evidence_records_hash, and validates the patched JSON.
USAGE
}

source_file=""
users_file=""
steps_file=""
events_file=""
txs_file=""
witnesses_file=""
replay_inputs_file=""
filtering_file=""
inclusion_candidates_file=""
inclusions_file=""
account_state_file=""
blocks_file=""
workload_events_file=""
openings_file=""
opened_payload_diagnostics_file=""
errors_file=""
pool_metrics_file=""
projection_links_file=""
scheduler_file=""
verifier_queue_file=""
out=""
patched_out=""
workload=""
chain_id="${GHOSTPOOL_E10_CHAIN_ID:-31337}"
tx_source="${GHOSTPOOL_E10_TX_SOURCE:-}"
features="${GHOSTPOOL_E10_FEATURES:-reth}"
compose_only=0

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
    --source)
      require_value "$1" "${2:-}"
      source_file="$2"
      shift 2
      ;;
    --users)
      require_value "$1" "${2:-}"
      users_file="$2"
      shift 2
      ;;
    --steps)
      require_value "$1" "${2:-}"
      steps_file="$2"
      shift 2
      ;;
    --events)
      require_value "$1" "${2:-}"
      events_file="$2"
      shift 2
      ;;
    --txs)
      require_value "$1" "${2:-}"
      txs_file="$2"
      shift 2
      ;;
    --witnesses)
      require_value "$1" "${2:-}"
      witnesses_file="$2"
      shift 2
      ;;
    --replay-inputs)
      require_value "$1" "${2:-}"
      replay_inputs_file="$2"
      shift 2
      ;;
    --filtering)
      require_value "$1" "${2:-}"
      filtering_file="$2"
      shift 2
      ;;
    --inclusion-candidates)
      require_value "$1" "${2:-}"
      inclusion_candidates_file="$2"
      shift 2
      ;;
    --inclusions)
      require_value "$1" "${2:-}"
      inclusions_file="$2"
      shift 2
      ;;
    --account-state)
      require_value "$1" "${2:-}"
      account_state_file="$2"
      shift 2
      ;;
    --blocks)
      require_value "$1" "${2:-}"
      blocks_file="$2"
      shift 2
      ;;
    --workload-events)
      require_value "$1" "${2:-}"
      workload_events_file="$2"
      shift 2
      ;;
    --openings)
      require_value "$1" "${2:-}"
      openings_file="$2"
      shift 2
      ;;
    --opened-payload-diagnostics)
      require_value "$1" "${2:-}"
      opened_payload_diagnostics_file="$2"
      shift 2
      ;;
    --errors)
      require_value "$1" "${2:-}"
      errors_file="$2"
      shift 2
      ;;
    --pool-metrics)
      require_value "$1" "${2:-}"
      pool_metrics_file="$2"
      shift 2
      ;;
    --projection-links)
      require_value "$1" "${2:-}"
      projection_links_file="$2"
      shift 2
      ;;
    --scheduler)
      require_value "$1" "${2:-}"
      scheduler_file="$2"
      shift 2
      ;;
    --verifier-queue)
      require_value "$1" "${2:-}"
      verifier_queue_file="$2"
      shift 2
      ;;
    --out)
      require_value "$1" "${2:-}"
      out="$2"
      shift 2
      ;;
    --patched-out)
      require_value "$1" "${2:-}"
      patched_out="$2"
      shift 2
      ;;
    --workload)
      require_value "$1" "${2:-}"
      workload="$2"
      shift 2
      ;;
    --chain-id)
      require_value "$1" "${2:-}"
      chain_id="$2"
      shift 2
      ;;
    --tx-source)
      require_value "$1" "${2:-}"
      tx_source="$2"
      shift 2
      ;;
    --features)
      require_value "$1" "${2:-}"
      features="$2"
      shift 2
      ;;
    --compose-only)
      compose_only=1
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

require_file() {
  local option="$1"
  local path="$2"
  if [[ -z "${path}" ]]; then
    echo "${option} is required" >&2
    exit 2
  fi
  if [[ ! -r "${path}" ]]; then
    echo "${option} must be a readable path: ${path}" >&2
    exit 2
  fi
}

require_file "--source" "${source_file}"
require_file "--users" "${users_file}"
require_file "--steps" "${steps_file}"
require_file "--events" "${events_file}"
require_file "--txs" "${txs_file}"
require_file "--witnesses" "${witnesses_file}"
require_file "--replay-inputs" "${replay_inputs_file}"
require_file "--filtering" "${filtering_file}"
require_file "--inclusion-candidates" "${inclusion_candidates_file}"
require_file "--inclusions" "${inclusions_file}"

if [[ -z "${out}" ]]; then
  echo "--out is required" >&2
  exit 2
fi

if [[ -z "${patched_out}" ]]; then
  if [[ "${out}" == *.json ]]; then
    patched_out="${out%.json}.patched.json"
  else
    patched_out="${out}.patched.json"
  fi
fi

if ! command -v jq >/dev/null 2>&1; then
  echo "jq is required to compose operator evidence JSON" >&2
  exit 2
fi

if [[ ! "${chain_id}" =~ ^[0-9]+$ ]]; then
  echo "--chain-id must be a nonnegative integer: ${chain_id}" >&2
  exit 2
fi

out_dir="$(dirname "${out}")"
out_base="$(basename "${out}")"
patched_out_dir="$(dirname "${patched_out}")"
patched_out_base="$(basename "${patched_out}")"
mkdir -p "${out_dir}" "${patched_out_dir}"
tmp_out="$(mktemp "${out_dir}/.${out_base}.tmp.XXXXXX")"
tmp_patched_out="$(mktemp "${patched_out_dir}/.${patched_out_base}.tmp.XXXXXX")"
tmp_dir="$(mktemp -d)"
trap 'rm -rf "${tmp_dir}"; rm -f "${tmp_out}" "${tmp_patched_out}"' EXIT

source_json="${tmp_dir}/source.json"
users_json="${tmp_dir}/users.json"
steps_json="${tmp_dir}/steps.json"
events_json="${tmp_dir}/events.json"
txs_json="${tmp_dir}/txs.json"
witnesses_json="${tmp_dir}/witnesses.json"
replay_inputs_json="${tmp_dir}/replay_inputs.json"
filtering_json="${tmp_dir}/filtering.json"
inclusion_candidates_json="${tmp_dir}/inclusion_candidates.json"
inclusions_json="${tmp_dir}/inclusions.json"
account_state_json="${tmp_dir}/account_state.json"
blocks_json="${tmp_dir}/blocks.json"
workload_events_json="${tmp_dir}/workload_events.json"
openings_json="${tmp_dir}/openings.json"
opened_payload_diagnostics_json="${tmp_dir}/opened_payload_diagnostics.json"
errors_json="${tmp_dir}/errors.json"
pool_metrics_json="${tmp_dir}/pool_metrics.json"
projection_links_json="${tmp_dir}/projection_links.json"
scheduler_json="${tmp_dir}/scheduler.json"
verifier_queue_json="${tmp_dir}/verifier_queue.json"

copy_json_object() {
  local input="$1"
  local output="$2"
  local stable_input="${output}.input"
  cp "${input}" "${stable_input}"
  if ! jq -e 'type == "object"' "${stable_input}" >/dev/null; then
    echo "expected JSON object: ${input}" >&2
    exit 2
  fi
  jq -c '.' "${stable_input}" >"${output}"
}

json_or_jsonl_array() {
  local input="$1"
  local output="$2"
  local stable_input="${output}.input"
  cp "${input}" "${stable_input}"
  if jq -e 'type == "array"' "${stable_input}" >/dev/null 2>&1; then
    jq -c '.' "${stable_input}" >"${output}"
  else
    jq -s -c '.' "${stable_input}" >"${output}"
  fi
}

optional_json_or_jsonl_array() {
  local input="$1"
  local output="$2"
  if [[ -n "${input}" ]]; then
    require_file "optional record array" "${input}"
    json_or_jsonl_array "${input}" "${output}"
  else
    printf '[]\n' >"${output}"
  fi
}

copy_json_object "${source_file}" "${source_json}"
json_or_jsonl_array "${users_file}" "${users_json}"
json_or_jsonl_array "${steps_file}" "${steps_json}"
json_or_jsonl_array "${events_file}" "${events_json}"
json_or_jsonl_array "${txs_file}" "${txs_json}"
json_or_jsonl_array "${witnesses_file}" "${witnesses_json}"
json_or_jsonl_array "${replay_inputs_file}" "${replay_inputs_json}"
json_or_jsonl_array "${filtering_file}" "${filtering_json}"
json_or_jsonl_array "${inclusion_candidates_file}" "${inclusion_candidates_json}"
json_or_jsonl_array "${inclusions_file}" "${inclusions_json}"
optional_json_or_jsonl_array "${account_state_file}" "${account_state_json}"
optional_json_or_jsonl_array "${blocks_file}" "${blocks_json}"
optional_json_or_jsonl_array "${workload_events_file}" "${workload_events_json}"
optional_json_or_jsonl_array "${openings_file}" "${openings_json}"
optional_json_or_jsonl_array "${opened_payload_diagnostics_file}" "${opened_payload_diagnostics_json}"
optional_json_or_jsonl_array "${errors_file}" "${errors_json}"
optional_json_or_jsonl_array "${pool_metrics_file}" "${pool_metrics_json}"
optional_json_or_jsonl_array "${projection_links_file}" "${projection_links_json}"
optional_json_or_jsonl_array "${scheduler_file}" "${scheduler_json}"
optional_json_or_jsonl_array "${verifier_queue_file}" "${verifier_queue_json}"

jq -n \
  --slurpfile source "${source_json}" \
  --slurpfile users "${users_json}" \
  --slurpfile steps "${steps_json}" \
  --slurpfile events "${events_json}" \
  --slurpfile txs "${txs_json}" \
  --slurpfile witnesses "${witnesses_json}" \
  --slurpfile replay_inputs "${replay_inputs_json}" \
  --slurpfile filtering "${filtering_json}" \
  --slurpfile inclusion_candidates "${inclusion_candidates_json}" \
  --slurpfile inclusions "${inclusions_json}" \
  --slurpfile account_state "${account_state_json}" \
  --slurpfile blocks "${blocks_json}" \
  --slurpfile workload_events "${workload_events_json}" \
  --slurpfile openings "${openings_json}" \
  --slurpfile opened_payload_diagnostics "${opened_payload_diagnostics_json}" \
  --slurpfile errors "${errors_json}" \
  --slurpfile pool_metrics "${pool_metrics_json}" \
  --slurpfile projection_links "${projection_links_json}" \
  --slurpfile scheduler "${scheduler_json}" \
  --slurpfile verifier_queue "${verifier_queue_json}" \
  --arg workload "${workload}" \
  '{
    schema_version: 1,
    source: $source[0],
    workload: (if $workload == "" then null else $workload end),
    users: $users[0],
    steps: $steps[0],
    records: {
      events: $events[0],
      txs: $txs[0],
      witnesses: $witnesses[0],
      replay_inputs: $replay_inputs[0],
      filtering: $filtering[0],
      inclusion_candidates: $inclusion_candidates[0],
      inclusions: $inclusions[0],
      account_state: $account_state[0],
      blocks: $blocks[0],
      workload_events: $workload_events[0],
      openings: $openings[0],
      opened_payload_diagnostics: $opened_payload_diagnostics[0],
      errors: $errors[0],
      pool_metrics: $pool_metrics[0],
      projection_links: $projection_links[0],
      scheduler: $scheduler[0],
      verifier_queue: $verifier_queue[0]
    }
  }' >"${tmp_out}"
mv -f "${tmp_out}" "${out}"

echo "composed operator evidence: ${out}"

if [[ "${compose_only}" -eq 1 ]]; then
  exit 0
fi

check_args=(--chain-id "${chain_id}")
if [[ -n "${tx_source}" ]]; then
  check_args+=(--tx-source "${tx_source}")
fi

cargo run -p ghostpool-harness --features "${features}" -- \
  measure reth-live-submit-evidence-check \
  --input "${out}" \
  "${check_args[@]}" \
  --allow-hash-patch

cargo run -p ghostpool-harness --features "${features}" -- \
  measure reth-live-submit-evidence-hash \
  --input "${out}" \
  --out "${tmp_patched_out}"
mv -f "${tmp_patched_out}" "${patched_out}"

cargo run -p ghostpool-harness --features "${features}" -- \
  measure reth-live-submit-evidence-check \
  --input "${patched_out}" \
  "${check_args[@]}"

echo "patched and validated operator evidence: ${patched_out}"
