#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'USAGE'
Write a machine-readable E10 operator readiness report.

Usage:
  scripts/e10_readiness_report.sh [options]

Options:
  --suite-root <dir>              Suite root that should receive E10 outputs.
                                  Default: GHOSTPOOL_E10_SUITE_ROOT.
  --out <json>                    Report path. Default:
                                  <suite-root>/operator/e10-readiness-report.json
                                  or target/eval/e10-readiness-<utc>.json.
  --allow-missing-live-submit     Do not fail when GHOSTPOOL_LIVE_SUBMIT_EVIDENCE
                                  is absent. Useful before the operator has
                                  produced the live-submit JSON.
  --rpc-timeout <sec>             curl timeout for the witness RPC probe.
                                  Default: 2, or GHOSTPOOL_E10_RPC_TIMEOUT when set.
  -h, --help                      Show this help.

The report does not fabricate evidence. It only checks local readiness for the
real E10 workflow and points to scripts/e10_operator_run.sh for execution. The
Reth DB value must be the MDBX database directory containing mdbx.dat, not the
datadir root or the mdbx.dat file itself. When that marker exists and the
chain/range inputs are valid, the report also runs ghostpool-harness
measure reth-db-check so marker-only or unreadable canonical-header databases
remain blocked. If GHOSTPOOL_SP1_ELF is unset, the report uses
target/sp1/ghostpool-sp1-leaf as the default SP1 leaf ELF path. A configured
witness RPC endpoint is probed with eth_chainId, eth_blockNumber, and
eth_getProof against an exact block identifier so a dead or non-witness
endpoint cannot pass readiness by shape alone.
USAGE
}

suite_root="${GHOSTPOOL_E10_SUITE_ROOT:-}"
out=""
allow_missing_live_submit=0
rpc_timeout="${GHOSTPOOL_E10_RPC_TIMEOUT:-2}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --suite-root)
      suite_root="${2:-}"
      shift 2
      ;;
    --out)
      out="${2:-}"
      shift 2
      ;;
    --allow-missing-live-submit)
      allow_missing_live_submit=1
      shift
      ;;
    --rpc-timeout)
      if [[ $# -lt 2 || -z "${2:-}" ]]; then
        echo "--rpc-timeout requires a value" >&2
        exit 2
      fi
      rpc_timeout="${2:-}"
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

if [[ ! "${rpc_timeout}" =~ ^[0-9]+$ || "${rpc_timeout}" == "0" ]]; then
  echo "--rpc-timeout must be a positive integer: ${rpc_timeout}" >&2
  exit 2
fi

stamp="$(date -u +%Y%m%dT%H%M%SZ)"
generated_at="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
default_sp1_elf="target/sp1/ghostpool-sp1-leaf"
sp1_elf="${GHOSTPOOL_SP1_ELF:-${default_sp1_elf}}"
sp1_elf_source="env"
if [[ -z "${GHOSTPOOL_SP1_ELF:-}" ]]; then
  sp1_elf_source="default"
fi
if [[ -z "${out}" ]]; then
  if [[ -n "${suite_root}" ]]; then
    out="${suite_root}/operator/e10-readiness-report.json"
  else
    out="target/eval/e10-readiness-${stamp}.json"
  fi
fi

ids=()
statuses=()
details=()

add_check() {
  ids+=("$1")
  statuses+=("$2")
  details+=("$3")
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

is_positive_uint() {
  [[ "$1" =~ ^[0-9]+$ && "$1" != "0" ]]
}

is_uint() {
  [[ "$1" =~ ^[0-9]+$ ]]
}

is_hex_32_bytes() {
  local stripped="${1#0x}"
  [[ "${stripped}" =~ ^[0-9a-fA-F]{64}$ ]]
}

reth_db_status() {
  local value="$1"
  if [[ -z "${value}" ]]; then
    printf 'missing'
  elif [[ ! -e "${value}" ]]; then
    printf 'not-found'
  elif [[ -f "${value}" && "$(basename "${value}")" == "mdbx.dat" ]]; then
    printf 'file-not-directory'
  elif [[ ! -d "${value}" ]]; then
    printf 'not-directory'
  elif [[ ! -r "${value}" || ! -x "${value}" ]]; then
    printf 'not-readable'
  elif [[ ! -f "${value}/mdbx.dat" || ! -r "${value}/mdbx.dat" ]]; then
    printf 'missing-mdbx-dat'
  else
    printf 'has-mdbx-dat'
  fi
}

feature_present() {
  local feature="$1"
  local features="$2"
  local normalized=" ${features//,/ } "
  [[ "${normalized}" == *" ${feature} "* ]]
}

jq_available() {
  command -v jq >/dev/null 2>&1
}

tool_available() {
  command -v "$1" >/dev/null 2>&1
}

last_nonempty_line() {
  local value="$1"
  printf '%s\n' "${value}" | sed '/^[[:space:]]*$/d' | tail -n 1
}

probe_witness_rpc() {
  local endpoint="$1"
  local timeout="$2"
  local chain_response
  local block_response
  local proof_response
  local chain_id_result
  local block_number_result
  local proof_result_type

  if ! tool_available curl; then
    printf 'fail|curl is unavailable'
    return
  fi
  if ! jq_available; then
    printf 'fail|jq is unavailable for witness RPC response parsing'
    return
  fi

  chain_response="$(curl -sS --max-time "${timeout}" -H 'content-type: application/json' --data '{"jsonrpc":"2.0","method":"eth_chainId","params":[],"id":1}' "${endpoint}" 2>/dev/null || true)"
  block_response="$(curl -sS --max-time "${timeout}" -H 'content-type: application/json' --data '{"jsonrpc":"2.0","method":"eth_blockNumber","params":[],"id":2}' "${endpoint}" 2>/dev/null || true)"
  chain_id_result="$(jq -r '.result // empty' <<<"${chain_response}" 2>/dev/null || true)"
  block_number_result="$(jq -r '.result // empty' <<<"${block_response}" 2>/dev/null || true)"

  if [[ -z "${chain_response}" && -z "${block_response}" ]]; then
    printf 'fail|RPC probe returned no data'
  elif [[ ! "${chain_id_result}" =~ ^0x[0-9a-fA-F]+$ || ! "${block_number_result}" =~ ^0x[0-9a-fA-F]+$ ]]; then
    printf 'fail|RPC responded without hex chainId/blockNumber result fields'
  else
    proof_response="$(curl -sS --max-time "${timeout}" -H 'content-type: application/json' --data "{\"jsonrpc\":\"2.0\",\"method\":\"eth_getProof\",\"params\":[\"0x0000000000000000000000000000000000000000\",[],{\"blockNumber\":\"${block_number_result}\"}],\"id\":3}" "${endpoint}" 2>/dev/null || true)"
    proof_result_type="$(jq -r 'if (.result.accountProof | type) == "array" then "account-proof" else (.error.message // "missing-account-proof") end' <<<"${proof_response}" 2>/dev/null || true)"
    if [[ "${proof_result_type}" == "account-proof" ]]; then
      printf 'pass|eth_chainId=%s eth_blockNumber=%s eth_getProof=account-proof' "${chain_id_result}" "${block_number_result}"
    else
      printf 'fail|eth_getProof did not return accountProof for exact block %s: %s' "${block_number_result}" "${proof_result_type:-empty-response}"
    fi
  fi
}

if [[ -z "${suite_root}" ]]; then
  add_check "suite_root" "fail" "GHOSTPOOL_E10_SUITE_ROOT or --suite-root is required for final-suite readiness"
elif [[ ! -d "${suite_root}" ]]; then
  add_check "suite_root" "fail" "suite root does not exist: ${suite_root}"
elif [[ ! -d "${suite_root}/runs" ]]; then
  add_check "suite_root" "fail" "suite root has no runs/ directory: ${suite_root}"
else
  add_check "suite_root" "pass" "suite root has a runs/ directory: ${suite_root}"
fi

if [[ -n "${suite_root}" && -f "${suite_root}/assembly-manifest.json" ]]; then
  add_check "suite_assembly_manifest" "pass" "assembly manifest exists: ${suite_root}/assembly-manifest.json"
elif [[ -n "${suite_root}" ]]; then
  add_check "suite_assembly_manifest" "warn" "assembly manifest is absent; suite may still be valid but provenance is weaker"
fi

if [[ -x "scripts/e10_operator_run.sh" ]]; then
  add_check "e10_operator_wrapper" "pass" "operator workflow wrapper is executable: scripts/e10_operator_run.sh"
else
  add_check "e10_operator_wrapper" "fail" "operator workflow wrapper is missing or not executable: scripts/e10_operator_run.sh"
fi

pre_e10_package="${suite_root}/aggregate-strict-pre-e10/paper-package.json"
require_complete_package="${suite_root}/aggregate-strict-require-complete-missing-e10/paper-package.json"
if [[ -n "${suite_root}" && -f "${pre_e10_package}" ]] && jq_available; then
  paper_count="$(jq -r '.suite_summary.paper_usable_experiment_count // "unknown"' "${pre_e10_package}")"
  e10_status="$(jq -r '((.suite_summary.experiments // [])[] | select(.experiment=="E10") | .status) // "unknown"' "${pre_e10_package}")"
  if [[ "${paper_count}" == "9" && "${e10_status}" == "missing" ]]; then
    add_check "pre_e10_aggregate" "pass" "strict pre-E10 aggregate is 9/10 with E10 missing"
  else
    add_check "pre_e10_aggregate" "warn" "strict pre-E10 aggregate is not the expected 9/10 state: paper_usable_experiment_count=${paper_count}, E10=${e10_status}"
  fi
elif [[ -n "${suite_root}" ]]; then
  add_check "pre_e10_aggregate" "warn" "strict pre-E10 paper-package.json not found or jq unavailable"
fi

if [[ -n "${suite_root}" && -f "${require_complete_package}" ]] && jq_available; then
  complete="$(jq -r 'if (.suite_summary | has("all_required_paper_usable")) then (.suite_summary.all_required_paper_usable | tostring) else "unknown" end' "${require_complete_package}")"
  e10_blocker="$(jq -r '((.suite_summary.experiments // [])[] | select(.experiment=="E10") | .blocker) // "none"' "${require_complete_package}")"
  if [[ "${complete}" == "false" && "${e10_blocker}" != "none" ]]; then
    add_check "fail_closed_aggregate" "pass" "fail-closed diagnostic package exists and blocks on E10: ${e10_blocker}"
  else
    add_check "fail_closed_aggregate" "warn" "fail-closed diagnostic package did not expose the expected E10 blocker"
  fi
elif [[ -n "${suite_root}" ]]; then
  add_check "fail_closed_aggregate" "warn" "fail-closed diagnostic paper-package.json not found"
fi

reth_status="$(reth_db_status "${GHOSTPOOL_RETH_DB:-}")"
if [[ "${reth_status}" == "missing" ]]; then
  add_check "GHOSTPOOL_RETH_DB" "fail" "missing read-only Reth MDBX database path"
elif [[ "${reth_status}" == "not-found" ]]; then
  add_check "GHOSTPOOL_RETH_DB" "fail" "path does not exist: ${GHOSTPOOL_RETH_DB}"
elif [[ "${reth_status}" == "file-not-directory" ]]; then
  add_check "GHOSTPOOL_RETH_DB" "fail" "must point to the Reth database directory, not mdbx.dat: ${GHOSTPOOL_RETH_DB}"
elif [[ "${reth_status}" == "not-directory" ]]; then
  add_check "GHOSTPOOL_RETH_DB" "fail" "must be a Reth MDBX database directory: ${GHOSTPOOL_RETH_DB}"
elif [[ "${reth_status}" == "not-readable" ]]; then
  add_check "GHOSTPOOL_RETH_DB" "fail" "directory is not readable/searchable: ${GHOSTPOOL_RETH_DB}"
elif [[ "${reth_status}" == "missing-mdbx-dat" ]]; then
  add_check "GHOSTPOOL_RETH_DB" "fail" "directory does not contain a readable Reth MDBX data file: ${GHOSTPOOL_RETH_DB}/mdbx.dat"
else
  add_check "GHOSTPOOL_RETH_DB" "pass" "Reth MDBX marker exists: ${GHOSTPOOL_RETH_DB}/mdbx.dat"
fi

if [[ -z "${GHOSTPOOL_WITNESS_RPC:-}" ]]; then
  add_check "GHOSTPOOL_WITNESS_RPC" "fail" "missing JSON-RPC endpoint serving EIP-1898 eth_getProof"
else
  add_check "GHOSTPOOL_WITNESS_RPC" "pass" "endpoint configured"
  witness_rpc_probe="$(probe_witness_rpc "${GHOSTPOOL_WITNESS_RPC}" "${rpc_timeout}")"
  witness_rpc_probe_status="${witness_rpc_probe%%|*}"
  witness_rpc_probe_detail="${witness_rpc_probe#*|}"
  add_check "GHOSTPOOL_WITNESS_RPC.probe" "${witness_rpc_probe_status}" "${witness_rpc_probe_detail}"
fi

if [[ -z "${GHOSTPOOL_E10_SIGNING_SCALAR:-}" ]]; then
  add_check "GHOSTPOOL_E10_SIGNING_SCALAR" "fail" "missing disposable secp256k1 signing scalar; generate one with: cargo run -q -p ghostpool-harness -- measure signing-scalar --output env"
elif ! is_hex_32_bytes "${GHOSTPOOL_E10_SIGNING_SCALAR}"; then
  add_check "GHOSTPOOL_E10_SIGNING_SCALAR" "fail" "must be a valid 32-byte hex string; validate with: cargo run -q -p ghostpool-harness -- measure signing-scalar --check <hex>"
elif ! scalar_check_output="$(cargo run -q -p ghostpool-harness -- measure signing-scalar --check "${GHOSTPOOL_E10_SIGNING_SCALAR}" 2>&1 >/dev/null)"; then
  scalar_check_tail="$(last_nonempty_line "${scalar_check_output}")"
  add_check "GHOSTPOOL_E10_SIGNING_SCALAR" "fail" "32-byte hex value is not a valid nonzero secp256k1 scalar: ${scalar_check_tail:-unknown scalar parser failure}"
else
  add_check "GHOSTPOOL_E10_SIGNING_SCALAR" "pass" "nonzero secp256k1 scalar accepted by harness parser"
fi

if [[ ! -f "${sp1_elf}" || ! -r "${sp1_elf}" ]]; then
  add_check "GHOSTPOOL_SP1_ELF" "fail" "SP1 ELF is not a readable file: ${sp1_elf} (${sp1_elf_source})"
else
  add_check "GHOSTPOOL_SP1_ELF" "pass" "SP1 ELF is readable: ${sp1_elf} (${sp1_elf_source})"
fi

features="${GHOSTPOOL_E10_FEATURES:-reth json-rpc sp1}"
for feature in reth json-rpc sp1; do
  if feature_present "${feature}" "${features}"; then
    add_check "GHOSTPOOL_E10_FEATURES.${feature}" "pass" "feature '${feature}' is enabled"
  else
    add_check "GHOSTPOOL_E10_FEATURES.${feature}" "fail" "feature '${feature}' is required for strict E10 evidence"
  fi
done

chain_id="${GHOSTPOOL_E10_CHAIN_ID:-31337}"
if is_positive_uint "${chain_id}"; then
  add_check "GHOSTPOOL_E10_CHAIN_ID" "pass" "chain id is a positive integer: ${chain_id}"
else
  add_check "GHOSTPOOL_E10_CHAIN_ID" "fail" "chain id must be a positive integer: ${chain_id}"
fi

block_count="${GHOSTPOOL_E10_BLOCK_COUNT:-1}"
if is_positive_uint "${block_count}"; then
  add_check "GHOSTPOOL_E10_BLOCK_COUNT" "pass" "block count is a positive integer: ${block_count}"
else
  add_check "GHOSTPOOL_E10_BLOCK_COUNT" "fail" "block count must be a positive integer: ${block_count}"
fi

start_block_valid=1
if [[ -n "${GHOSTPOOL_E10_START_BLOCK:-}" ]]; then
  if is_uint "${GHOSTPOOL_E10_START_BLOCK}"; then
    add_check "GHOSTPOOL_E10_START_BLOCK" "pass" "start block is a nonnegative integer: ${GHOSTPOOL_E10_START_BLOCK}"
  else
    start_block_valid=0
    add_check "GHOSTPOOL_E10_START_BLOCK" "fail" "start block must be a nonnegative integer: ${GHOSTPOOL_E10_START_BLOCK}"
  fi
fi

if [[ "${reth_status}" == "has-mdbx-dat" ]] \
  && feature_present reth "${features}" \
  && is_positive_uint "${chain_id}" \
  && is_positive_uint "${block_count}" \
  && [[ "${start_block_valid}" -eq 1 ]]; then
  reth_range_args=(--block-count "${block_count}")
  if [[ -n "${GHOSTPOOL_E10_START_BLOCK:-}" ]]; then
    reth_range_args+=(--start-block "${GHOSTPOOL_E10_START_BLOCK}")
  fi
  if reth_check_output="$(cargo run -p ghostpool-harness --features "${features}" -- \
    measure reth-db-check \
    --reth-db "${GHOSTPOOL_RETH_DB}" \
    --chain-id "${chain_id}" \
    "${reth_range_args[@]}" 2>&1)"; then
    add_check "reth_db_canonical_access" "pass" "Reth DB opened read-only and canonical-header access passed"
  else
    reth_check_tail="$(last_nonempty_line "${reth_check_output}")"
    add_check "reth_db_canonical_access" "fail" "Reth DB marker exists but canonical-header access failed: ${reth_check_tail}"
  fi
else
  add_check "reth_db_canonical_access" "warn" "not attempted because Reth DB, feature, chain id, or block range prerequisites are not ready"
fi

if [[ -z "${GHOSTPOOL_LIVE_SUBMIT_EVIDENCE:-}" ]]; then
  if [[ "${allow_missing_live_submit}" -eq 1 ]]; then
    add_check "GHOSTPOOL_LIVE_SUBMIT_EVIDENCE" "warn" "missing operator live-submit JSON; header and prepare can run, but final suite cannot complete"
  else
    add_check "GHOSTPOOL_LIVE_SUBMIT_EVIDENCE" "fail" "missing operator live-submit JSON required for final E10 admission"
  fi
elif [[ ! -f "${GHOSTPOOL_LIVE_SUBMIT_EVIDENCE}" || ! -r "${GHOSTPOOL_LIVE_SUBMIT_EVIDENCE}" ]]; then
  if [[ "${allow_missing_live_submit}" -eq 1 ]]; then
    add_check "GHOSTPOOL_LIVE_SUBMIT_EVIDENCE" "warn" "operator live-submit JSON is not readable yet: ${GHOSTPOOL_LIVE_SUBMIT_EVIDENCE}; header and prepare can run, but final suite cannot complete"
  else
    add_check "GHOSTPOOL_LIVE_SUBMIT_EVIDENCE" "fail" "operator live-submit JSON is not readable: ${GHOSTPOOL_LIVE_SUBMIT_EVIDENCE}"
  fi
else
  add_check "GHOSTPOOL_LIVE_SUBMIT_EVIDENCE" "pass" "operator live-submit JSON is readable: ${GHOSTPOOL_LIVE_SUBMIT_EVIDENCE}"
fi

overall_status="ready"
for status in "${statuses[@]}"; do
  if [[ "${status}" == "fail" ]]; then
    overall_status="blocked"
    break
  elif [[ "${status}" == "warn" && "${overall_status}" == "ready" ]]; then
    overall_status="needs-review"
  fi
done

next_command="GHOSTPOOL_E10_SUITE_ROOT=${suite_root} scripts/e10_operator_run.sh"
if [[ -n "${GHOSTPOOL_E10_TX_SOURCE:-}" ]]; then
  next_command="GHOSTPOOL_E10_TX_SOURCE=${GHOSTPOOL_E10_TX_SOURCE} ${next_command}"
fi

out_dir="$(dirname "${out}")"
out_base="$(basename "${out}")"
mkdir -p "${out_dir}"
tmp_out="$(mktemp "${out_dir}/.${out_base}.tmp.XXXXXX")"
trap 'rm -f "${tmp_out}"' EXIT

{
  printf '{\n'
  printf '  "schema_version": 1,\n'
  printf '  "generated_at": "%s",\n' "$(json_escape "${generated_at}")"
  printf '  "status": "%s",\n' "$(json_escape "${overall_status}")"
  printf '  "suite_root": "%s",\n' "$(json_escape "${suite_root}")"
  printf '  "next_command": "%s",\n' "$(json_escape "${next_command}")"
  printf '  "paper_claim_boundary": "%s",\n' "$(json_escape "E10 is not paper-complete until real Reth canonical-header evidence, real SP1 exact-witness prepare evidence, operator live-submit/include/confirm evidence, strict suite aggregation, and figure rendering all pass.")"
  printf '  "required_external_inputs": [\n'
  printf '    {"id": "GHOSTPOOL_RETH_DB", "purpose": "read-only Reth MDBX database directory with canonical-header access"},\n'
  printf '    {"id": "GHOSTPOOL_WITNESS_RPC", "purpose": "JSON-RPC endpoint serving eth_chainId, eth_blockNumber, and exact-block eth_getProof"},\n'
  printf '    {"id": "GHOSTPOOL_E10_SIGNING_SCALAR", "purpose": "disposable secp256k1 scalar for prepare-only transaction construction"},\n'
  printf '    {"id": "GHOSTPOOL_SP1_ELF", "purpose": "compiled SP1 leaf guest ELF; defaults to target/sp1/ghostpool-sp1-leaf"},\n'
  printf '    {"id": "GHOSTPOOL_LIVE_SUBMIT_EVIDENCE", "purpose": "operator-produced live-submit evidence JSON packaged from a real sidecar/Reth run"}\n'
  printf '  ],\n'
  printf '  "next_steps": [\n'
  printf '    {"id": "environment_probe", "command": "%s", "goal": "record sanitized local Reth/RPC/SP1/operator readiness without creating evidence"},\n' "$(json_escape "scripts/e10_env_probe.sh --suite-root ${suite_root} --rpc-timeout ${rpc_timeout}")"
  printf '    {"id": "operator_handoff", "command": "%s", "goal": "create the concrete operator input templates and ordered command bundle for this suite root"},\n' "$(json_escape "scripts/e10_operator_handoff.sh --suite-root ${suite_root}")"
  printf '    {"id": "e10_execution", "command": "%s", "goal": "run canonical-header observation, SP1 exact-witness prepare, live-submit import, and strict aggregation after required inputs exist"},\n' "$(json_escape "${next_command}")"
  printf '    {"id": "final_figures", "command": "%s", "goal": "render paper figures only after complete strict E1-E10 admission passes"}\n' "$(json_escape "scripts/final_paper_suite.sh --suite-root ${suite_root}")"
  printf '  ],\n'
  printf '  "checks": [\n'
  for index in "${!ids[@]}"; do
    if [[ "${index}" -gt 0 ]]; then
      printf ',\n'
    fi
    printf '    {"id": "%s", "status": "%s", "detail": "%s"}' \
      "$(json_escape "${ids[$index]}")" \
      "$(json_escape "${statuses[$index]}")" \
      "$(json_escape "${details[$index]}")"
  done
  printf '\n  ]\n'
  printf '}\n'
} >"${tmp_out}"
mv -f "${tmp_out}" "${out}"
trap - EXIT

echo "E10 readiness report written: ${out}"
echo "E10 readiness status: ${overall_status}"

if [[ "${overall_status}" == "blocked" ]]; then
  exit 1
fi
