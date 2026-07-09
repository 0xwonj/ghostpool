#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'USAGE'
Probe local readiness for real E10 Reth/operator execution.

Usage:
  scripts/e10_env_probe.sh [options]

Options:
  --suite-root <dir>      Suite root that should receive the probe report.
  --out <json>            Output report. Default:
                          <suite-root>/operator/e10-environment-probe.json
                          or target/eval/e10-environment-probe-<utc>.json.
  --search-root <dir>     Root to search for Reth DB markers. Default: $HOME.
  --max-depth <n>         Search depth for Reth DB markers. Default: 6.
  --skip-search           Do not scan the local filesystem for Reth DB markers.
  --rpc-timeout <sec>     curl timeout for optional witness RPC probe.
                          Default: 2, or GHOSTPOOL_E10_RPC_TIMEOUT when set.
  -h, --help              Show this help.

The probe does not start Reth, download chain data, or reveal private material.
It records paths, tool availability, candidate DB markers, and sanitized
environment status so E10 blockers are reproducible. A configured Reth DB path
must be the MDBX database directory containing mdbx.dat, not the datadir root or
the mdbx.dat file itself. If GHOSTPOOL_SP1_ELF is unset, the probe checks the
default target/sp1/ghostpool-sp1-leaf path.
USAGE
}

suite_root="${GHOSTPOOL_E10_SUITE_ROOT:-}"
out=""
search_root="${HOME:-.}"
max_depth=6
skip_search=0
rpc_timeout="${GHOSTPOOL_E10_RPC_TIMEOUT:-2}"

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
    --out)
      require_value "$1" "${2:-}"
      out="$2"
      shift 2
      ;;
    --search-root)
      require_value "$1" "${2:-}"
      search_root="$2"
      shift 2
      ;;
    --max-depth)
      require_value "$1" "${2:-}"
      max_depth="$2"
      shift 2
      ;;
    --skip-search)
      skip_search=1
      shift
      ;;
    --rpc-timeout)
      require_value "$1" "${2:-}"
      rpc_timeout="$2"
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

if [[ ! "${max_depth}" =~ ^[0-9]+$ ]]; then
  echo "--max-depth must be a nonnegative integer: ${max_depth}" >&2
  exit 2
fi

if [[ ! "${rpc_timeout}" =~ ^[0-9]+$ || "${rpc_timeout}" == "0" ]]; then
  echo "--rpc-timeout must be a positive integer: ${rpc_timeout}" >&2
  exit 2
fi

stamp="$(date -u +%Y%m%dT%H%M%SZ)"
generated_at="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
if [[ -z "${out}" ]]; then
  if [[ -n "${suite_root}" ]]; then
    out="${suite_root}/operator/e10-environment-probe.json"
  else
    out="target/eval/e10-environment-probe-${stamp}.json"
  fi
fi

json_escape() {
  local value="$1"
  value="${value//\\/\\\\}"
  value="${value//\"/\\\"}"
  value="${value//$'\n'/\\n}"
  value="${value//$'\r'/\\r}"
  value="${value//$'\t'/\\t}"
  printf '%s' "${value}"
}

tool_path() {
  command -v "$1" 2>/dev/null || true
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

readable_file_status() {
  local value="$1"
  if [[ -z "${value}" ]]; then
    printf 'missing'
  elif [[ -f "${value}" && -r "${value}" ]]; then
    printf 'readable'
  else
    printf 'not-readable'
  fi
}

check_signing_scalar_status() {
  local value="$1"
  local stripped="${value#0x}"
  if [[ -z "${value}" ]]; then
    printf 'missing'
  elif [[ "${stripped}" =~ ^[0-9a-fA-F]{64}$ ]]; then
    if cargo run -q -p ghostpool-harness -- measure signing-scalar --check "${value}" >/dev/null 2>&1; then
      printf 'valid-scalar'
    else
      printf 'invalid-scalar'
    fi
  else
    printf 'invalid-shape'
  fi
}

fingerprint_path() {
  local value="$1"
  if [[ -z "${value}" ]]; then
    printf ''
  else
    printf '%s' "${value}"
  fi
}

rpc_probe_status="not-run"
rpc_probe_detail=""
rpc_chain_id=""
rpc_block_number=""
rpc_get_proof_status="not-run"
if [[ -n "${GHOSTPOOL_WITNESS_RPC:-}" ]]; then
  curl_path="$(tool_path curl)"
  if [[ -z "${curl_path}" ]]; then
    rpc_probe_status="blocked"
    rpc_probe_detail="curl is unavailable"
  else
    rpc_payload_chain='{"jsonrpc":"2.0","method":"eth_chainId","params":[],"id":1}'
    rpc_payload_block='{"jsonrpc":"2.0","method":"eth_blockNumber","params":[],"id":2}'
    chain_response="$(curl -sS --max-time "${rpc_timeout}" -H 'content-type: application/json' --data "${rpc_payload_chain}" "${GHOSTPOOL_WITNESS_RPC}" 2>/dev/null || true)"
    block_response="$(curl -sS --max-time "${rpc_timeout}" -H 'content-type: application/json' --data "${rpc_payload_block}" "${GHOSTPOOL_WITNESS_RPC}" 2>/dev/null || true)"
    if [[ -n "${chain_response}" && -n "${block_response}" ]] && command -v jq >/dev/null 2>&1; then
      rpc_chain_id="$(jq -r '.result // empty' <<<"${chain_response}" 2>/dev/null || true)"
      rpc_block_number="$(jq -r '.result // empty' <<<"${block_response}" 2>/dev/null || true)"
      if [[ "${rpc_chain_id}" =~ ^0x[0-9a-fA-F]+$ && "${rpc_block_number}" =~ ^0x[0-9a-fA-F]+$ ]]; then
        proof_response="$(curl -sS --max-time "${rpc_timeout}" -H 'content-type: application/json' --data "{\"jsonrpc\":\"2.0\",\"method\":\"eth_getProof\",\"params\":[\"0x0000000000000000000000000000000000000000\",[],{\"blockNumber\":\"${rpc_block_number}\"}],\"id\":3}" "${GHOSTPOOL_WITNESS_RPC}" 2>/dev/null || true)"
        if jq -e '(.result.accountProof | type) == "array"' <<<"${proof_response}" >/dev/null 2>&1; then
          rpc_probe_status="pass"
          rpc_probe_detail="eth_chainId, eth_blockNumber, and eth_getProof returned results"
          rpc_get_proof_status="pass"
        else
          rpc_probe_status="fail"
          rpc_probe_detail="eth_getProof did not return accountProof for exact block"
          rpc_get_proof_status="fail"
        fi
      else
        rpc_probe_status="fail"
        rpc_probe_detail="RPC responded without expected hex chainId/blockNumber result fields"
      fi
    elif [[ -n "${chain_response}" || -n "${block_response}" ]]; then
      rpc_probe_status="needs-review"
      rpc_probe_detail="RPC returned data but jq is unavailable or response parsing failed"
    else
      rpc_probe_status="fail"
      rpc_probe_detail="RPC probe returned no data"
    fi
  fi
fi

out_dir="$(dirname "${out}")"
out_base="$(basename "${out}")"
mkdir -p "${out_dir}"
candidate_file="$(mktemp "${out_dir}/.${out_base}.candidates.XXXXXX")"
tmp_out="$(mktemp "${out_dir}/.${out_base}.tmp.XXXXXX")"
trap 'rm -f "${candidate_file}" "${tmp_out}"' EXIT
: >"${candidate_file}"
if [[ "${skip_search}" -eq 0 && -d "${search_root}" ]]; then
  find "${search_root}" -maxdepth "${max_depth}" -type f \( -name mdbx.dat -o -name mdbx.lck -o -name CURRENT -o -name LOCK \) 2>/dev/null \
    | grep -Ei 'reth|mdbx|ethereum|mainnet|sepolia|holesky|chain' \
    | sort \
    | head -50 >"${candidate_file}" || true
fi

candidate_count="$(wc -l <"${candidate_file}" | tr -d ' ')"
reth_db_status_value="$(reth_db_status "${GHOSTPOOL_RETH_DB:-}")"
witness_rpc_status="missing"
if [[ -n "${GHOSTPOOL_WITNESS_RPC:-}" ]]; then
  witness_rpc_status="configured"
fi
signing_scalar_status="$(check_signing_scalar_status "${GHOSTPOOL_E10_SIGNING_SCALAR:-}")"
sp1_elf="${GHOSTPOOL_SP1_ELF:-target/sp1/ghostpool-sp1-leaf}"
sp1_elf_source="env"
if [[ -z "${GHOSTPOOL_SP1_ELF:-}" ]]; then
  sp1_elf_source="default"
fi
sp1_status="$(readable_file_status "${sp1_elf}")"
live_submit_status="$(readable_file_status "${GHOSTPOOL_LIVE_SUBMIT_EVIDENCE:-}")"

overall_status="blocked"
if [[ "${reth_db_status_value}" == "has-mdbx-dat" \
  && "${witness_rpc_status}" == "configured" \
  && "${signing_scalar_status}" == "valid-scalar" \
  && "${sp1_status}" == "readable" ]]; then
  overall_status="prepare-ready"
  if [[ "${live_submit_status}" == "readable" ]]; then
    overall_status="final-ready"
  fi
fi

{
  printf '{\n'
  printf '  "schema_version": 1,\n'
  printf '  "generated_at": "%s",\n' "$(json_escape "${generated_at}")"
  printf '  "status": "%s",\n' "$(json_escape "${overall_status}")"
  printf '  "suite_root": "%s",\n' "$(json_escape "${suite_root}")"
  printf '  "search": {"root": "%s", "max_depth": %s, "skipped": %s, "candidate_count": %s},\n' \
    "$(json_escape "${search_root}")" \
    "${max_depth}" \
    "$(if [[ "${skip_search}" -eq 1 ]]; then printf 'true'; else printf 'false'; fi)" \
    "${candidate_count}"
  printf '  "tools": {\n'
  printf '    "reth": "%s",\n' "$(json_escape "$(tool_path reth)")"
  printf '    "jq": "%s",\n' "$(json_escape "$(tool_path jq)")"
  printf '    "curl": "%s",\n' "$(json_escape "$(tool_path curl)")"
  printf '    "cargo": "%s"\n' "$(json_escape "$(tool_path cargo)")"
  printf '  },\n'
  printf '  "environment": {\n'
  printf '    "GHOSTPOOL_RETH_DB": {"status": "%s", "path": "%s"},\n' \
    "$(json_escape "${reth_db_status_value}")" \
    "$(json_escape "$(fingerprint_path "${GHOSTPOOL_RETH_DB:-}")")"
  printf '    "GHOSTPOOL_WITNESS_RPC": {"status": "%s", "configured": %s},\n' \
    "$(json_escape "${witness_rpc_status}")" \
    "$(if [[ -n "${GHOSTPOOL_WITNESS_RPC:-}" ]]; then printf 'true'; else printf 'false'; fi)"
  printf '    "GHOSTPOOL_E10_SIGNING_SCALAR": {"status": "%s", "value_redacted": true},\n' \
    "$(json_escape "${signing_scalar_status}")"
  printf '    "GHOSTPOOL_SP1_ELF": {"status": "%s", "path": "%s", "source": "%s"},\n' \
    "$(json_escape "${sp1_status}")" \
    "$(json_escape "$(fingerprint_path "${sp1_elf}")")" \
    "$(json_escape "${sp1_elf_source}")"
  printf '    "GHOSTPOOL_LIVE_SUBMIT_EVIDENCE": {"status": "%s", "path": "%s"}\n' \
    "$(json_escape "${live_submit_status}")" \
    "$(json_escape "$(fingerprint_path "${GHOSTPOOL_LIVE_SUBMIT_EVIDENCE:-}")")"
  printf '  },\n'
  printf '  "witness_rpc_probe": {"status": "%s", "detail": "%s", "chain_id": "%s", "block_number": "%s", "get_proof_status": "%s"},\n' \
    "$(json_escape "${rpc_probe_status}")" \
    "$(json_escape "${rpc_probe_detail}")" \
    "$(json_escape "${rpc_chain_id}")" \
    "$(json_escape "${rpc_block_number}")" \
    "$(json_escape "${rpc_get_proof_status}")"
  printf '  "reth_db_candidates": [\n'
  index=0
  while IFS= read -r candidate; do
    if [[ "${index}" -gt 0 ]]; then
      printf ',\n'
    fi
    printf '    "%s"' "$(json_escape "${candidate}")"
    index=$((index + 1))
  done <"${candidate_file}"
  printf '\n  ],\n'
  printf '  "next_commands": [\n'
  printf '    "%s",\n' "$(json_escape "scripts/e10_readiness_report.sh --suite-root ${suite_root}")"
  printf '    "%s"\n' "$(json_escape "scripts/final_paper_suite.sh --suite-root ${suite_root}")"
  printf '  ]\n'
  printf '}\n'
} >"${tmp_out}"
mv -f "${tmp_out}" "${out}"
rm -f "${candidate_file}"
trap - EXIT

echo "E10 environment probe written: ${out}"
echo "E10 environment status: ${overall_status}"

if [[ "${overall_status}" == "blocked" ]]; then
  exit 1
fi
