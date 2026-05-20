#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'USAGE'
Run the E10 operator/Reth evidence workflow.

Usage:
  scripts/e10_operator_run.sh [--preflight-only] [--rpc-timeout <sec>]

Required environment:
  GHOSTPOOL_RETH_DB                  Read-only Reth MDBX database directory containing mdbx.dat.
                                      --preflight-only also opens it and checks canonical headers.
  GHOSTPOOL_WITNESS_RPC             JSON-RPC endpoint serving EIP-1898 eth_getProof.
  GHOSTPOOL_E10_SIGNING_SCALAR      Disposable secp256k1 scalar for prepare-only tx.

Optional environment:
  GHOSTPOOL_SP1_ELF                 SP1 leaf ELF path. Default: target/sp1/ghostpool-sp1-leaf.
  GHOSTPOOL_E10_ROOT                Output root. Default: target/eval/e10-operator-<utc>.
  GHOSTPOOL_E10_RUN_ID              Run-id prefix. Default: e10-operator-<utc>.
  GHOSTPOOL_E10_FEATURES            Cargo features. Default: reth json-rpc sp1.
  GHOSTPOOL_E10_CHAIN_ID            EVM chain ID. Default: 31337.
  GHOSTPOOL_E10_TX_SOURCE           Optional exact live-submit tx_source label.
  GHOSTPOOL_E10_BLOCK_COUNT         Canonical Reth blocks to observe. Default: 1.
  GHOSTPOOL_E10_START_BLOCK         Optional first canonical block number.
  GHOSTPOOL_E10_RPC_TIMEOUT         Witness RPC probe timeout. Default: 2.
  GHOSTPOOL_LIVE_SUBMIT_EVIDENCE    Operator live-submit JSON to hash and import.
  GHOSTPOOL_E10_SUITE_ROOT          Existing E1-E9/E10 suite root to receive E10 outputs and aggregate.
  GHOSTPOOL_E10_SUITE_OUT           Strict aggregate output path.

Options:
  --preflight-only                  Check environment, Reth DB canonical-header access, witness RPC,
                                      and live-submit evidence contract, then exit.
  --rpc-timeout <sec>               curl timeout for the witness RPC probe.
                                      Default: 2, or GHOSTPOOL_E10_RPC_TIMEOUT when set.
  -h, --help                        Show this help.

The script does not fabricate E10 live-submit evidence. If
GHOSTPOOL_LIVE_SUBMIT_EVIDENCE is absent, it still produces the canonical-header
and SP1 prepare-only bundles, then stops before the live-submit import.
When GHOSTPOOL_LIVE_SUBMIT_EVIDENCE is present, it must describe the same
Reth-anchored prepared transaction lineage as the prepare bundle: anchor,
nullifier, and tx_commit must line up for strict suite admission. Its source
attestation must also include a nonzero operator_transcript_hash for the raw
operator-side RPC/sidecar transcript bundle.
USAGE
}

preflight_only=0
rpc_timeout="${GHOSTPOOL_E10_RPC_TIMEOUT:-2}"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --help|-h)
      usage
      exit 0
      ;;
    --preflight-only)
      preflight_only=1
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
    *)
      echo "unknown argument: ${1}" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [[ ! "${rpc_timeout}" =~ ^[0-9]+$ || "${rpc_timeout}" == "0" ]]; then
  echo "--rpc-timeout must be a positive integer: ${rpc_timeout}" >&2
  exit 2
fi

require_env() {
  local name="$1"
  if [[ -z "${!name:-}" ]]; then
    echo "missing required environment: ${name}" >&2
    usage >&2
    exit 2
  fi
}

require_reth_db() {
  local name="$1"
  local value="$2"
  if [[ -f "${value}" && "$(basename "${value}")" == "mdbx.dat" ]]; then
    echo "${name} must point to the Reth database directory, not the mdbx.dat file: ${value}" >&2
    exit 2
  fi
  if [[ ! -d "${value}" ]]; then
    echo "${name} must be a Reth MDBX database directory containing mdbx.dat: ${value}" >&2
    exit 2
  fi
  if [[ ! -r "${value}" || ! -x "${value}" ]]; then
    echo "${name} directory must be readable and searchable: ${value}" >&2
    exit 2
  fi
  if [[ ! -f "${value}/mdbx.dat" || ! -r "${value}/mdbx.dat" ]]; then
    echo "${name} must contain a readable Reth MDBX data file: ${value}/mdbx.dat" >&2
    exit 2
  fi
}

require_readable_file() {
  local name="$1"
  local value="$2"
  if [[ ! -f "${value}" || ! -r "${value}" ]]; then
    echo "${name} must be a readable file: ${value}" >&2
    exit 2
  fi
}

require_positive_uint() {
  local name="$1"
  local value="$2"
  if [[ ! "${value}" =~ ^[0-9]+$ || "${value}" == "0" ]]; then
    echo "${name} must be a positive integer: ${value}" >&2
    exit 2
  fi
}

require_uint() {
  local name="$1"
  local value="$2"
  if [[ ! "${value}" =~ ^[0-9]+$ ]]; then
    echo "${name} must be a nonnegative integer: ${value}" >&2
    exit 2
  fi
}

require_signing_scalar() {
  local name="$1"
  local value="$2"
  local stripped="${value#0x}"
  if [[ ! "${stripped}" =~ ^[0-9a-fA-F]{64}$ ]]; then
    echo "${name} must be a 32-byte hex string, with or without 0x prefix." >&2
    echo "Generate one with: cargo run -q -p ghostpool-harness -- measure signing-scalar --output env" >&2
    exit 2
  fi
  if ! scalar_check_output="$(cargo run -q -p ghostpool-harness -- measure signing-scalar --check "${value}" 2>&1 >/dev/null)"; then
    scalar_check_tail="$(printf '%s\n' "${scalar_check_output}" | sed '/^[[:space:]]*$/d' | tail -n 1)"
    echo "${name} must be a nonzero secp256k1 scalar accepted by the harness parser." >&2
    if [[ -n "${scalar_check_tail}" ]]; then
      echo "${scalar_check_tail}" >&2
    fi
    exit 2
  fi
}

require_feature() {
  local feature="$1"
  local normalized=" ${features//,/ } "
  if [[ "${normalized}" != *" ${feature} "* ]]; then
    echo "GHOSTPOOL_E10_FEATURES must include '${feature}' for strict E10 evidence: ${features}" >&2
    exit 2
  fi
}

require_witness_rpc_probe() {
  local endpoint="$1"
  local timeout="$2"
  local chain_response
  local block_response
  local proof_response
  local chain_id_result
  local block_number_result
  local proof_result_type

  if ! command -v curl >/dev/null 2>&1; then
    echo "curl is required to preflight GHOSTPOOL_WITNESS_RPC before long E10 commands." >&2
    exit 2
  fi
  if ! command -v jq >/dev/null 2>&1; then
    echo "jq is required to parse GHOSTPOOL_WITNESS_RPC preflight responses." >&2
    exit 2
  fi

  chain_response="$(curl -sS --max-time "${timeout}" -H 'content-type: application/json' --data '{"jsonrpc":"2.0","method":"eth_chainId","params":[],"id":1}' "${endpoint}" 2>/dev/null || true)"
  block_response="$(curl -sS --max-time "${timeout}" -H 'content-type: application/json' --data '{"jsonrpc":"2.0","method":"eth_blockNumber","params":[],"id":2}' "${endpoint}" 2>/dev/null || true)"
  chain_id_result="$(jq -r '.result // empty' <<<"${chain_response}" 2>/dev/null || true)"
  block_number_result="$(jq -r '.result // empty' <<<"${block_response}" 2>/dev/null || true)"

  if [[ ! "${chain_id_result}" =~ ^0x[0-9a-fA-F]+$ || ! "${block_number_result}" =~ ^0x[0-9a-fA-F]+$ ]]; then
    echo "GHOSTPOOL_WITNESS_RPC did not return eth_chainId and eth_blockNumber hex results." >&2
    exit 2
  fi
  proof_response="$(curl -sS --max-time "${timeout}" -H 'content-type: application/json' --data "{\"jsonrpc\":\"2.0\",\"method\":\"eth_getProof\",\"params\":[\"0x0000000000000000000000000000000000000000\",[],{\"blockNumber\":\"${block_number_result}\"}],\"id\":3}" "${endpoint}" 2>/dev/null || true)"
  proof_result_type="$(jq -r 'if (.result.accountProof | type) == "array" then "account-proof" else (.error.message // "missing-account-proof") end' <<<"${proof_response}" 2>/dev/null || true)"
  if [[ "${proof_result_type}" != "account-proof" ]]; then
    echo "GHOSTPOOL_WITNESS_RPC did not return eth_getProof accountProof for exact block ${block_number_result}: ${proof_result_type:-empty-response}" >&2
    exit 2
  fi
}

require_env GHOSTPOOL_RETH_DB
require_env GHOSTPOOL_WITNESS_RPC
require_env GHOSTPOOL_E10_SIGNING_SCALAR

stamp="$(date -u +%Y%m%dT%H%M%SZ)"
sp1_elf="${GHOSTPOOL_SP1_ELF:-target/sp1/ghostpool-sp1-leaf}"
suite_root="${GHOSTPOOL_E10_SUITE_ROOT:-}"
if [[ -n "${GHOSTPOOL_E10_ROOT:-}" ]]; then
  root="${GHOSTPOOL_E10_ROOT}"
elif [[ -n "${suite_root}" ]]; then
  root="${suite_root}"
else
  root="target/eval/e10-operator-${stamp}"
fi
if [[ -n "${suite_root}" && "${root}" != "${suite_root}" ]]; then
  echo "GHOSTPOOL_E10_ROOT must match GHOSTPOOL_E10_SUITE_ROOT when strict aggregation is requested." >&2
  echo "The aggregate scans only GHOSTPOOL_E10_SUITE_ROOT, so writing E10 bundles elsewhere would hide them from admission." >&2
  exit 2
fi
run_id="${GHOSTPOOL_E10_RUN_ID:-e10-operator-${stamp}}"
features="${GHOSTPOOL_E10_FEATURES:-reth json-rpc sp1}"
block_count="${GHOSTPOOL_E10_BLOCK_COUNT:-1}"
chain_id="${GHOSTPOOL_E10_CHAIN_ID:-31337}"
require_reth_db GHOSTPOOL_RETH_DB "${GHOSTPOOL_RETH_DB}"
require_readable_file GHOSTPOOL_SP1_ELF "${sp1_elf}"
require_signing_scalar GHOSTPOOL_E10_SIGNING_SCALAR "${GHOSTPOOL_E10_SIGNING_SCALAR}"
require_positive_uint GHOSTPOOL_E10_BLOCK_COUNT "${block_count}"
require_positive_uint GHOSTPOOL_E10_CHAIN_ID "${chain_id}"
require_feature reth
require_feature json-rpc
require_feature sp1
if [[ -n "${GHOSTPOOL_E10_START_BLOCK:-}" ]]; then
  require_uint GHOSTPOOL_E10_START_BLOCK "${GHOSTPOOL_E10_START_BLOCK}"
fi
if [[ -n "${GHOSTPOOL_LIVE_SUBMIT_EVIDENCE:-}" ]]; then
  require_readable_file GHOSTPOOL_LIVE_SUBMIT_EVIDENCE "${GHOSTPOOL_LIVE_SUBMIT_EVIDENCE}"
fi
if [[ -n "${suite_root}" && ! -d "${suite_root}" ]]; then
  echo "GHOSTPOOL_E10_SUITE_ROOT must be an existing suite root directory: ${suite_root}" >&2
  exit 2
fi
require_witness_rpc_probe "${GHOSTPOOL_WITNESS_RPC}" "${rpc_timeout}"
header_out="${root}/runs/${run_id}-header"
prepare_out="${root}/runs/${run_id}-sp1-prepare"
operator_dir="${root}/operator"
import_out="${root}/runs/${run_id}-live-submit-import"
reth_range_args=(--block-count "${block_count}")
if [[ -n "${GHOSTPOOL_E10_START_BLOCK:-}" ]]; then
  reth_range_args+=(--start-block "${GHOSTPOOL_E10_START_BLOCK}")
fi
common_run_args=(--chain-id "${chain_id}")
evidence_check_args=(--chain-id "${chain_id}" --allow-hash-patch)
if [[ -n "${GHOSTPOOL_E10_TX_SOURCE:-}" ]]; then
  common_run_args+=(--tx-source "${GHOSTPOOL_E10_TX_SOURCE}")
  evidence_check_args+=(--tx-source "${GHOSTPOOL_E10_TX_SOURCE}")
fi

if [[ "${preflight_only}" -eq 1 ]]; then
  echo "Checking Reth DB canonical header access..."
  cargo run -p ghostpool-harness --features "${features}" -- \
    measure reth-db-check \
    --reth-db "${GHOSTPOOL_RETH_DB}" \
    --chain-id "${chain_id}" \
    "${reth_range_args[@]}"
  if [[ -n "${GHOSTPOOL_LIVE_SUBMIT_EVIDENCE:-}" ]]; then
    echo "Checking operator live-submit evidence contract..."
    cargo run -p ghostpool-harness --features "${features}" -- \
      measure reth-live-submit-evidence-check \
      --input "${GHOSTPOOL_LIVE_SUBMIT_EVIDENCE}" \
      "${evidence_check_args[@]}"
  fi
  echo "E10 preflight passed."
  echo "E10 output root: ${root}"
  echo "E10 chain id: ${chain_id}"
  echo "SP1 ELF: ${sp1_elf}"
  echo "Reth block range args: ${reth_range_args[*]}"
  if [[ -n "${GHOSTPOOL_E10_TX_SOURCE:-}" ]]; then
    echo "Expected live-submit tx_source: ${GHOSTPOOL_E10_TX_SOURCE}"
  else
    echo "Expected live-submit tx_source: any"
  fi
  if [[ -n "${GHOSTPOOL_LIVE_SUBMIT_EVIDENCE:-}" ]]; then
    echo "Operator live-submit evidence: ${GHOSTPOOL_LIVE_SUBMIT_EVIDENCE}"
  else
    echo "Operator live-submit evidence: not set"
  fi
  if [[ -n "${suite_root}" ]]; then
    echo "Strict suite root: ${suite_root}"
  else
    echo "Strict suite root: not set"
  fi
  exit 0
fi

mkdir -p "${operator_dir}"

echo "E10 output root: ${root}"
echo "E10 chain id: ${chain_id}"
echo "SP1 ELF: ${sp1_elf}"
echo "Reth block range args: ${reth_range_args[*]}"
echo "Running canonical Reth header observation..."
cargo run -p ghostpool-harness --features "${features}" -- \
  run reth-live \
  "${common_run_args[@]}" \
  --backend reth \
  --event-source reth-live \
  --profile evaluation \
  --artifact-mode full \
  --reth-db "${GHOSTPOOL_RETH_DB}" \
  "${reth_range_args[@]}" \
  --run-id "${run_id}-header" \
  --out "${header_out}"

echo "Running Reth exact-witness SP1 prepare-only evidence..."
cargo run -p ghostpool-harness --features "${features}" -- \
  run reth-live \
  "${common_run_args[@]}" \
  --backend reth \
  --event-source reth-live \
  --profile evaluation \
  --artifact-mode full \
  --reth-db "${GHOSTPOOL_RETH_DB}" \
  --witness-rpc "${GHOSTPOOL_WITNESS_RPC}" \
  --prepare-signing-scalar "${GHOSTPOOL_E10_SIGNING_SCALAR}" \
  --prover-mode real \
  --verifier-mode real \
  --proof-backend sp1-compressed \
  --sp1-elf "${sp1_elf}" \
  "${reth_range_args[@]}" \
  --run-id "${run_id}-sp1-prepare" \
  --out "${prepare_out}"

if [[ -n "${GHOSTPOOL_LIVE_SUBMIT_EVIDENCE:-}" ]]; then
  patched_evidence="${operator_dir}/reth-live-submit-evidence.patched.json"
  echo "Checking operator live-submit evidence contract..."
  cargo run -p ghostpool-harness --features "${features}" -- \
    measure reth-live-submit-evidence-check \
    --input "${GHOSTPOOL_LIVE_SUBMIT_EVIDENCE}" \
    "${evidence_check_args[@]}"

  echo "Hashing and patching operator live-submit evidence..."
  cargo run -p ghostpool-harness --features "${features}" -- \
    measure reth-live-submit-evidence-hash \
    --input "${GHOSTPOOL_LIVE_SUBMIT_EVIDENCE}" \
    --out "${patched_evidence}"

  echo "Importing operator live-submit evidence..."
  cargo run -p ghostpool-harness --features "${features}" -- \
    run reth-live \
    "${common_run_args[@]}" \
    --backend reth \
    --event-source reth-live \
    --profile evaluation \
    --artifact-mode full \
    --live-submit-evidence "${patched_evidence}" \
    --run-id "${run_id}-live-submit-import" \
    --out "${import_out}"
else
  echo "GHOSTPOOL_LIVE_SUBMIT_EVIDENCE is not set; live-submit import skipped."
fi

if [[ -n "${suite_root}" ]]; then
  suite_out="${GHOSTPOOL_E10_SUITE_OUT:-${suite_root}/aggregate-strict-e10-${stamp}}"
  echo "Running strict suite aggregate..."
  cargo run -p ghostpool-harness -- \
    aggregate "${suite_root}" \
    --suite \
    --paper-admission strict \
    --require-complete-suite \
    --out "${suite_out}"
else
  echo "GHOSTPOOL_E10_SUITE_ROOT is not set; strict suite aggregate skipped."
fi
