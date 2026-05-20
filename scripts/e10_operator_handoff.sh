#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'USAGE'
Write a concrete E10 operator handoff bundle for a suite root.

Usage:
  scripts/e10_operator_handoff.sh --suite-root <dir> [options]

Options:
  --suite-root <dir>        Final-suite-ready root that should receive E10.
  --out <dir>               Handoff output directory.
                            Default: <suite-root>/operator/e10-operator-handoff.
  --chain-id <id>           E10 chain id. Default: GHOSTPOOL_E10_CHAIN_ID or 31337.
  --block-count <n>         Reth blocks to observe. Default: GHOSTPOOL_E10_BLOCK_COUNT or 1.
  --tx-source <label>       Optional exact live-submit tx_source label.
  --sp1-elf <path>          SP1 ELF path for the env template.
                            Default: GHOSTPOOL_SP1_ELF or target/sp1/ghostpool-sp1-leaf.
  -h, --help                Show this help.

The handoff bundle contains commands and templates only. It does not fabricate
E10 evidence, start Reth, or submit transactions.
USAGE
}

suite_root=""
out=""
chain_id="${GHOSTPOOL_E10_CHAIN_ID:-31337}"
block_count="${GHOSTPOOL_E10_BLOCK_COUNT:-1}"
tx_source="${GHOSTPOOL_E10_TX_SOURCE:-}"
sp1_elf="${GHOSTPOOL_SP1_ELF:-target/sp1/ghostpool-sp1-leaf}"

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
    --chain-id)
      require_value "$1" "${2:-}"
      chain_id="$2"
      shift 2
      ;;
    --block-count)
      require_value "$1" "${2:-}"
      block_count="$2"
      shift 2
      ;;
    --tx-source)
      require_value "$1" "${2:-}"
      tx_source="$2"
      shift 2
      ;;
    --sp1-elf)
      require_value "$1" "${2:-}"
      sp1_elf="$2"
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

if [[ ! -d "${suite_root}/runs" ]]; then
  echo "suite root must contain runs/: ${suite_root}" >&2
  exit 2
fi

if [[ ! "${chain_id}" =~ ^[0-9]+$ || "${chain_id}" == "0" ]]; then
  echo "--chain-id must be a positive integer: ${chain_id}" >&2
  exit 2
fi

if [[ ! "${block_count}" =~ ^[0-9]+$ || "${block_count}" == "0" ]]; then
  echo "--block-count must be a positive integer: ${block_count}" >&2
  exit 2
fi

if [[ -z "${out}" ]]; then
  out="${suite_root}/operator/e10-operator-handoff"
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

mkdir -p "${out}"

env_template="${out}/env.template"
commands_sh="${out}/commands.sh"
pack_sh="${out}/pack-live-submit.sh"
readme="${out}/README.md"
manifest="${out}/handoff-manifest.json"
raw_evidence="${suite_root}/operator/reth-live-submit-evidence.raw.json"
patched_evidence="${suite_root}/operator/reth-live-submit-evidence.patched.json"
generated_at="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

cat >"${env_template}" <<EOF
# Source this file after replacing every placeholder.
export GHOSTPOOL_E10_SUITE_ROOT="${suite_root}"
export GHOSTPOOL_E10_CHAIN_ID="${chain_id}"
export GHOSTPOOL_E10_BLOCK_COUNT="${block_count}"
export GHOSTPOOL_RETH_DB="<reth-mdbx-db-path>"
export GHOSTPOOL_WITNESS_RPC="<eip-1898-witness-rpc-url>"
export GHOSTPOOL_E10_SIGNING_SCALAR="<32-byte-disposable-hex-scalar>"
export GHOSTPOOL_SP1_ELF="${sp1_elf}"
export GHOSTPOOL_LIVE_SUBMIT_EVIDENCE="${patched_evidence}"
EOF

if [[ -n "${tx_source}" ]]; then
  cat >>"${env_template}" <<EOF
export GHOSTPOOL_E10_TX_SOURCE="${tx_source}"
EOF
fi

cat >"${commands_sh}" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail

if [[ -z "${GHOSTPOOL_E10_SUITE_ROOT:-}" ]]; then
  echo "source env.template first" >&2
  exit 2
fi

scripts/e10_env_probe.sh --suite-root "${GHOSTPOOL_E10_SUITE_ROOT}"
scripts/e10_readiness_report.sh --suite-root "${GHOSTPOOL_E10_SUITE_ROOT}" --allow-missing-live-submit

# Produces canonical-header and SP1 prepare evidence. This intentionally stops
# before final aggregation unless GHOSTPOOL_LIVE_SUBMIT_EVIDENCE is readable.
scripts/final_paper_suite.sh --suite-root "${GHOSTPOOL_E10_SUITE_ROOT}" --prepare-only

# After pack-live-submit.sh has produced GHOSTPOOL_LIVE_SUBMIT_EVIDENCE, run:
scripts/e10_readiness_report.sh --suite-root "${GHOSTPOOL_E10_SUITE_ROOT}"
scripts/final_paper_suite.sh --suite-root "${GHOSTPOOL_E10_SUITE_ROOT}"
scripts/audit_paper_goal_completion.sh --suite-root "${GHOSTPOOL_E10_SUITE_ROOT}"
EOF
chmod +x "${commands_sh}"

cat >"${pack_sh}" <<EOF
#!/usr/bin/env bash
set -euo pipefail

if [[ -z "\${GHOSTPOOL_E10_SUITE_ROOT:-}" ]]; then
  echo "source env.template first" >&2
  exit 2
fi

tx_source_args=()
if [[ -n "\${GHOSTPOOL_E10_TX_SOURCE:-}" ]]; then
  tx_source_args=(--tx-source "\${GHOSTPOOL_E10_TX_SOURCE}")
fi

scripts/e10_live_submit_pack.sh \\
  --source "\${GHOSTPOOL_E10_SUITE_ROOT}/operator/source.json" \\
  --users "\${GHOSTPOOL_E10_SUITE_ROOT}/operator/users.jsonl" \\
  --steps "\${GHOSTPOOL_E10_SUITE_ROOT}/operator/steps.json" \\
  --events "\${GHOSTPOOL_E10_SUITE_ROOT}/operator/events.jsonl" \\
  --txs "\${GHOSTPOOL_E10_SUITE_ROOT}/operator/txs.jsonl" \\
  --witnesses "\${GHOSTPOOL_E10_SUITE_ROOT}/operator/witnesses.jsonl" \\
  --replay-inputs "\${GHOSTPOOL_E10_SUITE_ROOT}/operator/replay-inputs.jsonl" \\
  --filtering "\${GHOSTPOOL_E10_SUITE_ROOT}/operator/filtering.jsonl" \\
  --inclusion-candidates "\${GHOSTPOOL_E10_SUITE_ROOT}/operator/inclusion-candidates.jsonl" \\
  --inclusions "\${GHOSTPOOL_E10_SUITE_ROOT}/operator/inclusions.jsonl" \\
  --out "${raw_evidence}" \\
  --patched-out "${patched_evidence}" \\
  --chain-id "\${GHOSTPOOL_E10_CHAIN_ID}" \\
  "\${tx_source_args[@]}"
EOF
chmod +x "${pack_sh}"

cat >"${readme}" <<EOF
# E10 Operator Handoff

Generated at: ${generated_at}

Suite root:

\`\`\`text
${suite_root}
\`\`\`

This bundle contains commands and templates only. It does not fabricate E10
evidence, start Reth, or submit transactions.

## Files

- \`env.template\`: environment variables for the real Reth/SP1/operator run.
- \`commands.sh\`: ordered preflight, prepare, final-run, and audit commands.
- \`pack-live-submit.sh\`: packages operator-produced lifecycle records into
  \`${patched_evidence}\`.
- \`handoff-manifest.json\`: machine-readable handoff metadata.

## Required Operator Inputs

- Read-only Reth MDBX database path.
- Witness JSON-RPC endpoint serving EIP-1898 \`eth_getProof\`.
- Disposable 32-byte secp256k1 signing scalar.
- SP1 leaf ELF.
- Operator live-submit source, users, steps, events, txs, witnesses,
  replay-inputs, filtering, inclusion-candidates, and inclusions files.

## Sequence

\`\`\`text
source ${env_template}
${commands_sh}
${pack_sh}
scripts/final_paper_suite.sh --suite-root ${suite_root}
scripts/audit_paper_goal_completion.sh --suite-root ${suite_root}
\`\`\`

The final audit must report \`status=complete\` before the paper can cite the
E10 live/Reth result or figures.
EOF

cat >"${manifest}" <<EOF
{
  "schema_version": 1,
  "generated_at": "$(json_escape "${generated_at}")",
  "suite_root": "$(json_escape "${suite_root}")",
  "chain_id": ${chain_id},
  "block_count": ${block_count},
  "tx_source": "$(json_escape "${tx_source}")",
  "sp1_elf": "$(json_escape "${sp1_elf}")",
  "raw_live_submit_evidence": "$(json_escape "${raw_evidence}")",
  "patched_live_submit_evidence": "$(json_escape "${patched_evidence}")",
  "files": {
    "env_template": "$(json_escape "${env_template}")",
    "commands": "$(json_escape "${commands_sh}")",
    "pack_live_submit": "$(json_escape "${pack_sh}")",
    "readme": "$(json_escape "${readme}")"
  },
  "final_commands": [
    "$(json_escape "source ${env_template}")",
    "$(json_escape "${commands_sh}")",
    "$(json_escape "${pack_sh}")",
    "$(json_escape "scripts/final_paper_suite.sh --suite-root ${suite_root}")",
    "$(json_escape "scripts/audit_paper_goal_completion.sh --suite-root ${suite_root}")"
  ],
  "claim_boundary": "handoff metadata only; paper E10 claims require real operator evidence, strict final aggregate, and complete audit"
}
EOF

echo "E10 operator handoff written: ${out}"
echo "Handoff manifest: ${manifest}"
