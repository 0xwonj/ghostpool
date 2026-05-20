#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'USAGE'
Run the E10 operator/Reth evidence workflow.

Required environment:
  GHOSTPOOL_RETH_DB                  Read-only Reth MDBX database path.
  GHOSTPOOL_WITNESS_RPC             JSON-RPC endpoint serving EIP-1898 eth_getProof.
  GHOSTPOOL_E10_SIGNING_SCALAR      Disposable secp256k1 scalar for prepare-only tx.
  GHOSTPOOL_SP1_ELF                 SP1 leaf ELF path, usually target/sp1/ghostpool-sp1-leaf.

Optional environment:
  GHOSTPOOL_E10_ROOT                Output root. Default: target/eval/e10-operator-<utc>.
  GHOSTPOOL_E10_RUN_ID              Run-id prefix. Default: e10-operator-<utc>.
  GHOSTPOOL_E10_FEATURES            Cargo features. Default: reth json-rpc sp1.
  GHOSTPOOL_E10_BLOCK_COUNT         Canonical Reth blocks to observe. Default: 1.
  GHOSTPOOL_E10_START_BLOCK         Optional first canonical block number.
  GHOSTPOOL_LIVE_SUBMIT_EVIDENCE    Operator live-submit JSON to hash and import.
  GHOSTPOOL_E10_SUITE_ROOT          Existing E1-E9/E10 suite root to receive E10 outputs and aggregate.
  GHOSTPOOL_E10_SUITE_OUT           Strict aggregate output path.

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

if [[ "${1:-}" == "--help" || "${1:-}" == "-h" ]]; then
  usage
  exit 0
fi

require_env() {
  local name="$1"
  if [[ -z "${!name:-}" ]]; then
    echo "missing required environment: ${name}" >&2
    usage >&2
    exit 2
  fi
}

require_env GHOSTPOOL_RETH_DB
require_env GHOSTPOOL_WITNESS_RPC
require_env GHOSTPOOL_E10_SIGNING_SCALAR
require_env GHOSTPOOL_SP1_ELF

stamp="$(date -u +%Y%m%dT%H%M%SZ)"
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
header_out="${root}/runs/${run_id}-header"
prepare_out="${root}/runs/${run_id}-sp1-prepare"
operator_dir="${root}/operator"
import_out="${root}/runs/${run_id}-live-submit-import"
reth_range_args=(--block-count "${block_count}")
if [[ -n "${GHOSTPOOL_E10_START_BLOCK:-}" ]]; then
  reth_range_args+=(--start-block "${GHOSTPOOL_E10_START_BLOCK}")
fi

mkdir -p "${operator_dir}"

echo "E10 output root: ${root}"
echo "Reth block range args: ${reth_range_args[*]}"
echo "Running canonical Reth header observation..."
cargo run -p ghostpool-harness --features "${features}" -- \
  run reth-live \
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
  --sp1-elf "${GHOSTPOOL_SP1_ELF}" \
  "${reth_range_args[@]}" \
  --run-id "${run_id}-sp1-prepare" \
  --out "${prepare_out}"

if [[ -n "${GHOSTPOOL_LIVE_SUBMIT_EVIDENCE:-}" ]]; then
  patched_evidence="${operator_dir}/reth-live-submit-evidence.patched.json"
  echo "Hashing and patching operator live-submit evidence..."
  cargo run -p ghostpool-harness -- \
    measure reth-live-submit-evidence-hash \
    --input "${GHOSTPOOL_LIVE_SUBMIT_EVIDENCE}" \
    --out "${patched_evidence}"

  echo "Importing operator live-submit evidence..."
  cargo run -p ghostpool-harness --features "${features}" -- \
    run reth-live \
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
