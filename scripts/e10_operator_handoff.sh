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

shell_quote() {
  printf '%q' "$1"
}

mkdir -p "${out}"

env_template="${out}/env.template"
commands_sh="${out}/commands.sh"
make_scalar_sh="${out}/make-disposable-scalar.sh"
provenance_sh="${out}/compute-provenance.sh"
pack_sh="${out}/pack-live-submit.sh"
readme="${out}/README.md"
manifest="${out}/handoff-manifest.json"
required_inputs="${out}/required-inputs.json"
claim_checklist="${out}/claim-boundary-checklist.md"
templates_dir="${out}/templates"
raw_evidence="${suite_root}/operator/reth-live-submit-evidence.raw.json"
patched_evidence="${suite_root}/operator/reth-live-submit-evidence.patched.json"
provenance_json="${suite_root}/operator/source-provenance.json"
operator_command_file="${suite_root}/operator/operator-command.txt"
operator_transcript="${suite_root}/operator/raw-transcript"
operator_secret_dir="${suite_root}/operator/secrets"
signing_scalar_env="${operator_secret_dir}/e10-signing-scalar.env"
signing_scalar_public="${operator_secret_dir}/e10-signing-scalar.public.json"
generated_at="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
template_tx_source="${tx_source:-<operator-tx-source-label>}"
suite_root_shell="$(shell_quote "${suite_root}")"
chain_id_shell="$(shell_quote "${chain_id}")"
block_count_shell="$(shell_quote "${block_count}")"
sp1_elf_shell="$(shell_quote "${sp1_elf}")"
patched_evidence_shell="$(shell_quote "${patched_evidence}")"
raw_evidence_shell="$(shell_quote "${raw_evidence}")"
provenance_json_shell="$(shell_quote "${provenance_json}")"
operator_command_file_shell="$(shell_quote "${operator_command_file}")"
operator_transcript_shell="$(shell_quote "${operator_transcript}")"
operator_input_dir_shell="$(shell_quote "${suite_root}/operator")"
operator_secret_dir_shell="$(shell_quote "${operator_secret_dir}")"
signing_scalar_env_shell="$(shell_quote "${signing_scalar_env}")"

mkdir -p "${templates_dir}"

cat >"${env_template}" <<EOF
# Source this file after replacing every placeholder.
# GHOSTPOOL_RETH_DB must point at the MDBX database directory and must pass
# the harness canonical-header DB-open check in scripts/e10_readiness_report.sh.
# GHOSTPOOL_WITNESS_RPC must serve EIP-1898 eth_getProof for exact block
# identifiers; readiness and operator preflight actively probe this capability.
# Generate a disposable scalar with:
#   cargo run -q -p ghostpool-harness -- measure signing-scalar --output env
# Or run:
#   ${make_scalar_sh}
export GHOSTPOOL_E10_SUITE_ROOT=${suite_root_shell}
export GHOSTPOOL_E10_CHAIN_ID=${chain_id_shell}
export GHOSTPOOL_E10_BLOCK_COUNT=${block_count_shell}
export GHOSTPOOL_E10_RPC_TIMEOUT=2
export GHOSTPOOL_RETH_DB=$(shell_quote "<reth-mdbx-db-directory-containing-mdbx.dat>")
export GHOSTPOOL_WITNESS_RPC=$(shell_quote "<eip-1898-witness-rpc-url>")
export GHOSTPOOL_E10_OPERATOR_SECRET_DIR=${operator_secret_dir_shell}
export GHOSTPOOL_E10_SIGNING_SCALAR_ENV=${signing_scalar_env_shell}
if [[ -r "\${GHOSTPOOL_E10_SIGNING_SCALAR_ENV}" ]]; then
  # shellcheck disable=SC1090
  source "\${GHOSTPOOL_E10_SIGNING_SCALAR_ENV}"
else
  export GHOSTPOOL_E10_SIGNING_SCALAR=$(shell_quote "<32-byte-disposable-hex-scalar>")
fi
export GHOSTPOOL_SP1_ELF=${sp1_elf_shell}
export GHOSTPOOL_LIVE_SUBMIT_EVIDENCE=${patched_evidence_shell}
export GHOSTPOOL_E10_OPERATOR_INPUT_DIR=${operator_input_dir_shell}
export GHOSTPOOL_E10_OPERATOR_COMMAND_FILE=${operator_command_file_shell}
export GHOSTPOOL_E10_OPERATOR_TRANSCRIPT=${operator_transcript_shell}
export GHOSTPOOL_E10_PROVENANCE_JSON=${provenance_json_shell}
export GHOSTPOOL_E10_SUBMISSION_ENDPOINT=$(shell_quote "<live-sidecar-submission-endpoint-or-label>")
EOF

if [[ -n "${tx_source}" ]]; then
  tx_source_shell="$(shell_quote "${tx_source}")"
  cat >>"${env_template}" <<EOF
export GHOSTPOOL_E10_TX_SOURCE=${tx_source_shell}
EOF
fi

cat >"${make_scalar_sh}" <<EOF
#!/usr/bin/env bash
set -euo pipefail

suite_root="\${GHOSTPOOL_E10_SUITE_ROOT:-${suite_root}}"
secret_dir="\${GHOSTPOOL_E10_OPERATOR_SECRET_DIR:-\${suite_root}/operator/secrets}"
scalar_env="\${GHOSTPOOL_E10_SIGNING_SCALAR_ENV:-\${secret_dir}/e10-signing-scalar.env}"
public_json="\${secret_dir}/e10-signing-scalar.public.json"
force=0

if [[ "\${1:-}" == "--force" ]]; then
  force=1
elif [[ "\${1:-}" == "-h" || "\${1:-}" == "--help" ]]; then
  cat <<'USAGE'
Generate the disposable E10 signing scalar for this suite handoff.

Usage:
  make-disposable-scalar.sh [--force]

The secret scalar is written to:
  <suite-root>/operator/secrets/e10-signing-scalar.env

The public address-only metadata is written to:
  <suite-root>/operator/secrets/e10-signing-scalar.public.json

Do not reuse this scalar for funded accounts or production keys.
USAGE
  exit 0
elif [[ -n "\${1:-}" ]]; then
  echo "unknown argument: \$1" >&2
  exit 2
fi

if ! command -v jq >/dev/null 2>&1; then
  echo "jq is required to generate the disposable scalar handoff file" >&2
  exit 2
fi

if [[ -r "\${scalar_env}" && "\${force}" -eq 0 ]]; then
  echo "disposable scalar already exists: \${scalar_env}"
  echo "public metadata: \${public_json}"
  echo "use --force only if no prepare/live-submit evidence has been produced with the old scalar"
  exit 0
fi

mkdir -p "\${secret_dir}"
chmod 700 "\${secret_dir}"

scalar_json="\$(cargo run -q -p ghostpool-harness -- measure signing-scalar --output json)"
scalar="\$(jq -r '.scalar // empty' <<<"\${scalar_json}")"
address="\$(jq -r '.ethereum_address // empty' <<<"\${scalar_json}")"
if [[ -z "\${scalar}" || -z "\${address}" ]]; then
  echo "failed to parse signing scalar generator output" >&2
  exit 1
fi

cargo run -q -p ghostpool-harness -- measure signing-scalar --check "\${scalar}" >/dev/null

umask 077
scalar_tmp="\$(mktemp "\${secret_dir}/.e10-signing-scalar.env.XXXXXX")"
{
  printf '# Disposable E10 operator scalar. Do not commit or reuse for funded accounts.\\n'
  printf 'export GHOSTPOOL_E10_SIGNING_SCALAR=%q\\n' "\${scalar}"
} >"\${scalar_tmp}"
mv -f "\${scalar_tmp}" "\${scalar_env}"
chmod 600 "\${scalar_env}"

public_tmp="\$(mktemp "\${secret_dir}/.e10-signing-scalar.public.json.XXXXXX")"
jq '{
  schema_version,
  generated,
  status,
  ethereum_address,
  usage,
  warning
}' <<<"\${scalar_json}" >"\${public_tmp}"
mv -f "\${public_tmp}" "\${public_json}"
chmod 600 "\${public_json}"

echo "disposable scalar env written: \${scalar_env}"
echo "public scalar metadata written: \${public_json}"
echo "disposable scalar address: \${address}"
EOF
chmod +x "${make_scalar_sh}"

cat >"${commands_sh}" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail

if [[ -z "${GHOSTPOOL_E10_SUITE_ROOT:-}" ]]; then
  echo "source env.template first" >&2
  exit 2
fi
rpc_timeout="${GHOSTPOOL_E10_RPC_TIMEOUT:-2}"
operator_input_dir="${GHOSTPOOL_E10_OPERATOR_INPUT_DIR:-${GHOSTPOOL_E10_SUITE_ROOT}/operator}"
signing_scalar_env="${GHOSTPOOL_E10_SIGNING_SCALAR_ENV:-${operator_input_dir}/secrets/e10-signing-scalar.env}"

if [[ -z "${GHOSTPOOL_E10_SIGNING_SCALAR:-}" && -r "${signing_scalar_env}" ]]; then
  # shellcheck disable=SC1090
  source "${signing_scalar_env}"
fi

if [[ -z "${GHOSTPOOL_E10_SIGNING_SCALAR:-}" ]]; then
  echo "GHOSTPOOL_E10_SIGNING_SCALAR is not set; run make-disposable-scalar.sh or replace the placeholder in env.template." >&2
fi

if ! scripts/e10_env_probe.sh --suite-root "${GHOSTPOOL_E10_SUITE_ROOT}" --rpc-timeout "${rpc_timeout}"; then
  echo "E10 environment probe is blocked; readiness gate will report required fixes."
fi

# This readiness report opens GHOSTPOOL_RETH_DB through the harness Reth
# provider, probes GHOSTPOOL_WITNESS_RPC with exact-block eth_getProof, and
# requires canonical-header access before E10 can be ready.
scripts/e10_readiness_report.sh --suite-root "${GHOSTPOOL_E10_SUITE_ROOT}" --allow-missing-live-submit --rpc-timeout "${rpc_timeout}"

if [[ -n "${GHOSTPOOL_LIVE_SUBMIT_EVIDENCE:-}" && -r "${GHOSTPOOL_LIVE_SUBMIT_EVIDENCE}" ]]; then
  echo "live-submit evidence is ready; running final E10 aggregate and figures..."
  scripts/e10_readiness_report.sh --suite-root "${GHOSTPOOL_E10_SUITE_ROOT}" --rpc-timeout "${rpc_timeout}"
  scripts/final_paper_suite.sh --suite-root "${GHOSTPOOL_E10_SUITE_ROOT}" --rpc-timeout "${rpc_timeout}"
  scripts/audit_paper_goal_completion.sh --suite-root "${GHOSTPOOL_E10_SUITE_ROOT}"
else
  echo "live-submit evidence is not ready; running prepare-only E10 evidence production..."
  scripts/final_paper_suite.sh --suite-root "${GHOSTPOOL_E10_SUITE_ROOT}" --prepare-only --rpc-timeout "${rpc_timeout}"
  cat <<NEXT

Prepare-only finished. To complete E10:
  1. Produce real operator live-submit files under ${operator_input_dir}.
  2. Run compute-provenance.sh on the real operator command/config and transcript.
  3. Copy source_json_fields from source-provenance.json into source.json.
  4. Run pack-live-submit.sh to produce GHOSTPOOL_LIVE_SUBMIT_EVIDENCE.
  5. Re-run this commands.sh file to execute the final strict suite and figures.
NEXT
fi
EOF
chmod +x "${commands_sh}"

cat >"${provenance_sh}" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail

if [[ -z "${GHOSTPOOL_E10_SUITE_ROOT:-}" ]]; then
  echo "source env.template first" >&2
  exit 2
fi

input_dir="${GHOSTPOOL_E10_OPERATOR_INPUT_DIR:-${GHOSTPOOL_E10_SUITE_ROOT}/operator}"
command_file="${GHOSTPOOL_E10_OPERATOR_COMMAND_FILE:-${input_dir}/operator-command.txt}"
transcript="${GHOSTPOOL_E10_OPERATOR_TRANSCRIPT:-${input_dir}/raw-transcript}"
out_json="${GHOSTPOOL_E10_PROVENANCE_JSON:-${input_dir}/source-provenance.json}"

if [[ -z "${GHOSTPOOL_RETH_DB:-}" || -z "${GHOSTPOOL_WITNESS_RPC:-}" || -z "${GHOSTPOOL_E10_SUBMISSION_ENDPOINT:-}" ]]; then
  echo "GHOSTPOOL_RETH_DB, GHOSTPOOL_WITNESS_RPC, and GHOSTPOOL_E10_SUBMISSION_ENDPOINT must be set" >&2
  exit 2
fi

scripts/e10_operator_provenance.sh \
  --command-file "${command_file}" \
  --transcript "${transcript}" \
  --reth-db "${GHOSTPOOL_RETH_DB}" \
  --witness-rpc "${GHOSTPOOL_WITNESS_RPC}" \
  --submission-endpoint "${GHOSTPOOL_E10_SUBMISSION_ENDPOINT}" \
  --out "${out_json}"

echo "Copy source_json_fields from ${out_json} into ${input_dir}/source.json before running pack-live-submit.sh."
EOF
chmod +x "${provenance_sh}"

cat >"${pack_sh}" <<EOF
#!/usr/bin/env bash
set -euo pipefail

if [[ -z "\${GHOSTPOOL_E10_SUITE_ROOT:-}" ]]; then
  echo "source env.template first" >&2
  exit 2
fi

input_dir="\${GHOSTPOOL_E10_OPERATOR_INPUT_DIR:-\${GHOSTPOOL_E10_SUITE_ROOT}/operator}"
handoff_dir="\$(cd "\$(dirname "\${BASH_SOURCE[0]}")" && pwd -P)"

template_for() {
  case "\$1" in
    source.json) printf '%s/templates/source.template.json' "\${handoff_dir}" ;;
    users.jsonl) printf '%s/templates/users.template.jsonl' "\${handoff_dir}" ;;
    steps.jsonl) printf '%s/templates/steps.template.jsonl' "\${handoff_dir}" ;;
    events.jsonl) printf '%s/templates/events.template.jsonl' "\${handoff_dir}" ;;
    txs.jsonl) printf '%s/templates/txs.template.jsonl' "\${handoff_dir}" ;;
    witnesses.jsonl) printf '%s/templates/witnesses.template.jsonl' "\${handoff_dir}" ;;
    replay-inputs.jsonl) printf '%s/templates/replay-inputs.template.jsonl' "\${handoff_dir}" ;;
    filtering.jsonl) printf '%s/templates/filtering.template.jsonl' "\${handoff_dir}" ;;
    inclusion-candidates.jsonl) printf '%s/templates/inclusion-candidates.template.jsonl' "\${handoff_dir}" ;;
    inclusions.jsonl) printf '%s/templates/inclusions.template.jsonl' "\${handoff_dir}" ;;
    *) printf '%s/templates' "\${handoff_dir}" ;;
  esac
}

missing_inputs=0
for rel in source.json users.jsonl steps.jsonl events.jsonl txs.jsonl witnesses.jsonl replay-inputs.jsonl filtering.jsonl inclusion-candidates.jsonl inclusions.jsonl; do
  if [[ ! -r "\${input_dir}/\${rel}" ]]; then
    echo "missing E10 operator input: \${input_dir}/\${rel}" >&2
    echo "  template: \$(template_for "\${rel}")" >&2
    missing_inputs=1
  fi
done

if [[ "\${missing_inputs}" -ne 0 ]]; then
  echo "required input manifest: \${handoff_dir}/required-inputs.json" >&2
  echo "claim boundary checklist: \${handoff_dir}/claim-boundary-checklist.md" >&2
  exit 2
fi

placeholder_inputs=0
placeholder_scan="\$(mktemp)"
trap 'rm -f "\${placeholder_scan}"' EXIT
for rel in source.json users.jsonl steps.jsonl events.jsonl txs.jsonl witnesses.jsonl replay-inputs.jsonl filtering.jsonl inclusion-candidates.jsonl inclusions.jsonl; do
  if grep -n -E '<[^[:space:]>]+[^>]*>' "\${input_dir}/\${rel}" >"\${placeholder_scan}" 2>/dev/null; then
    echo "placeholder values remain in E10 operator input: \${input_dir}/\${rel}" >&2
    sed 's/^/  /' "\${placeholder_scan}" >&2
    echo "  replace every template placeholder before packaging evidence" >&2
    placeholder_inputs=1
  fi
done
rm -f "\${placeholder_scan}"
trap - EXIT

if [[ "\${placeholder_inputs}" -ne 0 ]]; then
  echo "templates are not evidence; see \${handoff_dir}/claim-boundary-checklist.md" >&2
  exit 2
fi

tx_source_args=()
if [[ -n "\${GHOSTPOOL_E10_TX_SOURCE:-}" ]]; then
  tx_source_args=(--tx-source "\${GHOSTPOOL_E10_TX_SOURCE}")
fi

scripts/e10_live_submit_pack.sh \\
  --source "\${input_dir}/source.json" \\
  --users "\${input_dir}/users.jsonl" \\
  --steps "\${input_dir}/steps.jsonl" \\
  --events "\${input_dir}/events.jsonl" \\
  --txs "\${input_dir}/txs.jsonl" \\
  --witnesses "\${input_dir}/witnesses.jsonl" \\
  --replay-inputs "\${input_dir}/replay-inputs.jsonl" \\
  --filtering "\${input_dir}/filtering.jsonl" \\
  --inclusion-candidates "\${input_dir}/inclusion-candidates.jsonl" \\
  --inclusions "\${input_dir}/inclusions.jsonl" \\
  --out ${raw_evidence_shell} \\
  --patched-out ${patched_evidence_shell} \\
  --chain-id "\${GHOSTPOOL_E10_CHAIN_ID}" \\
  "\${tx_source_args[@]}"
EOF
chmod +x "${pack_sh}"

cat >"${templates_dir}/source.template.json" <<EOF
{
  "privacy_class": "aggregate",
  "source_kind": "operator-reth-live-submit",
  "chain_id": ${chain_id},
  "event_source": "reth-live",
  "tx_source": "$(json_escape "${template_tx_source}")",
  "sidecar_run_id": "<operator-sidecar-run-id>",
  "source_commit": "<git-commit-used-by-operator-sidecar>",
  "source_command_hash": "0x<source_command_hash-from-source-provenance.json>",
  "operator_transcript_hash": "0x<operator_transcript_hash-from-source-provenance.json>",
  "evidence_records_hash": "0x0000000000000000000000000000000000000000000000000000000000000000",
  "reth_database_fingerprint": "<reth_database_fingerprint-from-source-provenance.json>",
  "witness_rpc_fingerprint": "<witness_rpc_fingerprint-from-source-provenance.json>",
  "submission_endpoint_fingerprint": "<submission_endpoint_fingerprint-from-source-provenance.json>",
  "capture_start_block": "<first-captured-reth-block-number>",
  "capture_start_block_hash": "0x<first-captured-reth-block-hash>",
  "capture_end_block": "<last-captured-reth-block-number>",
  "capture_end_block_hash": "0x<last-captured-reth-block-hash>",
  "captured_at_unix_ms": "<capture-finish-unix-ms>",
  "capture_duration_ms": "<capture-duration-ms>",
  "reth_node_label": "<operator-reth-node-label>",
  "witness_provider_label": "<operator-witness-provider-label>",
  "submission_transport": "live-sidecar",
  "inclusion_observer": "reth-canonical-chain",
  "confirmation_observer": "confirmed-nullifier-event",
  "exact_block_witnesses": true,
  "live_submission_transport": true,
  "confirmed_nullifier_events": true,
  "operator_notes": "Replace every placeholder with operator-produced values. The packer fills evidence_records_hash after hashing the rows."
}
EOF

cat >"${templates_dir}/users.template.jsonl" <<EOF
{"privacy_class":"restricted-diagnostic","label":"operator-user-0","address":"0x<40-hex-address>","tx_source":"$(json_escape "${template_tx_source}")","nonce_plan":"exact-reth-nonce-at-capture"}
EOF

cat >"${templates_dir}/steps.template.jsonl" <<'EOF'
{"step_id":"prepare-reth-live-exact-witness-tx","label":"prepare exact-block witness and encrypted envelope","started_at_unix_ms":"<unix-ms>","ended_at_unix_ms":"<unix-ms>","elapsed_ns":"<positive-ns>","status":"ok"}
{"step_id":"submit-reth-live-envelope","label":"submit encrypted envelope through live sidecar","started_at_unix_ms":"<unix-ms>","ended_at_unix_ms":"<unix-ms>","elapsed_ns":"<positive-ns>","status":"ok"}
{"step_id":"observe-reth-live-builder-inclusion","label":"observe selected candidate in canonical Reth block","started_at_unix_ms":"<unix-ms>","ended_at_unix_ms":"<unix-ms>","elapsed_ns":"<positive-ns>","status":"ok"}
{"step_id":"observe-reth-live-confirmation","label":"observe confirmed-nullifier event on canonical Reth chain","started_at_unix_ms":"<unix-ms>","ended_at_unix_ms":"<unix-ms>","elapsed_ns":"<positive-ns>","status":"ok"}
EOF

cat >"${templates_dir}/events.template.jsonl" <<'EOF'
{"event_kind":"new-block","block_number":"<canonical-block-number>","block_hash":"0x<canonical-block-hash>","parent_hash":"0x<parent-block-hash>","base_fee_per_gas":"0x<base-fee>","confirmed_nullifier_count":"<count>","confirmed_nullifiers":["0x<nullifier>"],"confirmed_artifacts":[{"protocol_version":1,"chain_id":"<chain-id>","admission_domain_id":"0x<domain-id>","commitment_suite_id":[1],"nullifier_h2c_suite_id":[1],"nullifier_index":"0x<nullifier>","source_kind":"reth-live-submit","source_tx_hash":"0x<source-tx-hash>","tx_commit":"0x<tx-commit>","gamma_sec1":null,"plaintext_certificate_hash":null}],"observed_at_unix_ms":"<unix-ms>","cursor":"reth-live:<block-number>:<block-hash>"}
EOF

cat >"${templates_dir}/txs.template.jsonl" <<EOF
{"privacy_class":"restricted-diagnostic","stage":"prepared","status":"ok","user_label":"operator-user-0","tx_source":"$(json_escape "${template_tx_source}")","sender":"0x<40-hex-address>","nonce":"<reth-nonce>","signed_tx_len":"<bytes>","nullifier":"0x<nullifier>","tx_commit":"0x<tx-commit>","anchor":{"block_hash":"0x<anchor-block-hash>","block_number":"<anchor-block-number>","state_root":"0x<anchor-state-root>","base_fee_per_gas":"0x<anchor-base-fee>"},"payload_commitment":"0x<payload-commitment>","ciphertext_commitment":"0x<ciphertext-commitment>","ciphertext_hash":"0x<ciphertext-hash>","ciphertext_len":"<bytes>","encryption_label":"reth-live-submit","encryption_randomness":"<operator-recorded-randomness-label>"}
{"privacy_class":"restricted-diagnostic","stage":"submitted","status":"ok","user_label":"operator-user-0","tx_source":"$(json_escape "${template_tx_source}")","sender":"0x<40-hex-address>","nonce":"<reth-nonce>","signed_tx_len":"<bytes>","nullifier":"0x<nullifier>","tx_commit":"0x<tx-commit>","anchor":{"block_hash":"0x<anchor-block-hash>","block_number":"<anchor-block-number>","state_root":"0x<anchor-state-root>","base_fee_per_gas":"0x<anchor-base-fee>"},"payload_commitment":"0x<payload-commitment>","ciphertext_commitment":"0x<ciphertext-commitment>","ciphertext_hash":"0x<ciphertext-hash>","ciphertext_len":"<bytes>","encryption_label":"reth-live-submit","encryption_randomness":"<operator-recorded-randomness-label>"}
EOF

cat >"${templates_dir}/witnesses.template.jsonl" <<'EOF'
{"privacy_class":"restricted-diagnostic","user_label":"operator-user-0","nullifier":"0x<nullifier>","witness_report":{"provider_kind":"Reth","exact_block_hash":"0x<anchor-block-hash>","chain_id":"<chain-id>","address_disclosed":true,"nonce_disclosed":true,"remote_endpoint_used":true,"disclosure":"restricted-diagnostic exact-block witness for E10"},"prover_report":{"backend_kind":"Sp1","proof_mode":"Sp1Compressed","manifest_hash":"0x<proof-manifest-hash>","protocol_hash":"0x<protocol-hash>","public_input_hash":"0x<public-input-hash>","proof_size_bytes":"<bytes>","proving_time":{"secs":"<seconds>","nanos":"<nanos>"},"privacy_profile":{"local_prover":true,"remote_witness_disclosure":true,"witness_disclosure":"restricted-diagnostic"},"warnings":[]}}
EOF

cat >"${templates_dir}/replay-inputs.template.jsonl" <<EOF
{"privacy_class":"restricted-diagnostic","user_label":"operator-user-0","tx_source":"$(json_escape "${template_tx_source}")","sender":"0x<40-hex-address>","nonce":"<reth-nonce>","anchor":{"block_hash":"0x<anchor-block-hash>","block_number":"<anchor-block-number>","state_root":"0x<anchor-state-root>","base_fee_per_gas":"0x<anchor-base-fee>"},"signed_tx":"0x<signed-tx-bytes>","signed_tx_len":"<bytes>","signed_tx_hash":"0x<signed-tx-hash>","account_proof":{"account_rlp":null,"proof_nodes":["0x<proof-node>"]},"witness_report":{"provider_kind":"Reth","exact_block_hash":"0x<anchor-block-hash>","chain_id":"<chain-id>","address_disclosed":true,"nonce_disclosed":true,"remote_endpoint_used":true,"disclosure":"restricted-diagnostic exact-block witness for E10"},"expected_envelope":{"nullifier":"0x<nullifier>","tx_commit":"0x<tx-commit>","payload_commitment":"0x<payload-commitment>","ciphertext_commitment":"0x<ciphertext-commitment>","ciphertext_len":"<bytes>","ciphertext_hash":"0x<ciphertext-hash>","encryption_label":"reth-live-submit","encryption_randomness":"<operator-recorded-randomness-label>","encryption_epoch":"<epoch-label>","encryption_seed":"<seed>"}}
EOF

cat >"${templates_dir}/filtering.template.jsonl" <<'EOF'
{"privacy_class":"stream-metrics","source":"reth-live-submit","confirmation_block_number":"<confirmation-block-number>","confirmation_block_hash":"0x<confirmation-block-hash>","confirmed_artifacts":[{"protocol_version":1,"chain_id":"<chain-id>","admission_domain_id":"0x<domain-id>","commitment_suite_id":[1],"nullifier_h2c_suite_id":[1],"nullifier_index":"0x<nullifier>","source_kind":"reth-live-submit","source_tx_hash":"0x<source-tx-hash>","tx_commit":"0x<tx-commit>","gamma_sec1":null,"plaintext_certificate_hash":null}],"candidate_count_before":"<count>","candidate_count_after":"<count>","pool_size_before":"<count>","pool_size_after":"<count>"}
EOF

cat >"${templates_dir}/inclusion-candidates.template.jsonl" <<'EOF'
{"privacy_class":"builder-visible-simulation","block_number":"<builder-block-number>","nullifier":"0x<nullifier>","tx_commit":"0x<tx-commit>","ciphertext_commitment":"0x<ciphertext-commitment>","payload_commitment":"0x<payload-commitment>","anchor_block_number":"<anchor-block-number>","anchor_block_hash":"0x<anchor-block-hash>","gas_limit":"<gas-limit>","max_fee_per_gas":"0x<max-fee>","max_priority_fee_per_gas":"0x<priority-fee>","candidate_sequence":0,"candidate_status":"selected","filter_reason":null}
EOF

cat >"${templates_dir}/inclusions.template.jsonl" <<'EOF'
{"privacy_class":"builder-visible-simulation","block_number":"<inclusion-block-number>","block_hash":"0x<inclusion-block-hash>","nullifier":"0x<nullifier>","tx_commit":"0x<tx-commit>","ciphertext_commitment":"0x<ciphertext-commitment>","inclusion_policy":"reth-live-submit","confirmation_artifact_hash":"0x<confirmed-nullifier-artifact-hash>"}
EOF

cat >"${required_inputs}" <<EOF
{
  "schema_version": 1,
  "generated_at": "$(json_escape "${generated_at}")",
  "suite_root": "$(json_escape "${suite_root}")",
  "operator_input_dir": "$(json_escape "${suite_root}/operator")",
  "pack_command": "$(json_escape "${pack_sh}")",
  "provenance_command": "$(json_escape "${provenance_sh}")",
  "required_inputs": [
    {"path": "source.json", "template": "templates/source.template.json", "schema": "crates/harness/schemas/reth-live-submit-evidence.schema.json#/source", "purpose": "operator source attestation, sanitized provenance, and capture range"},
    {"path": "users.jsonl", "template": "templates/users.template.jsonl", "schema": "crates/harness/schemas/users.schema.json", "purpose": "restricted diagnostic user labels and tx_source binding"},
    {"path": "steps.jsonl", "template": "templates/steps.template.jsonl", "schema": "crates/harness/schemas/reth-live-submit-evidence.schema.json#/step", "purpose": "ordered positive-latency prepare, submit, inclusion, and confirmation steps"},
    {"path": "events.jsonl", "template": "templates/events.template.jsonl", "schema": "crates/harness/schemas/events.schema.json", "purpose": "canonical Reth new-block and confirmed-nullifier event rows"},
    {"path": "txs.jsonl", "template": "templates/txs.template.jsonl", "schema": "crates/harness/schemas/txs.schema.json", "purpose": "prepared and submitted transaction lineage rows"},
    {"path": "witnesses.jsonl", "template": "templates/witnesses.template.jsonl", "schema": "crates/harness/schemas/witnesses.schema.json", "purpose": "Reth exact-block witness and SP1 proof report rows"},
    {"path": "replay-inputs.jsonl", "template": "templates/replay-inputs.template.jsonl", "schema": "crates/harness/schemas/replay-inputs.schema.json", "purpose": "operator replay input and signed transaction rows"},
    {"path": "filtering.jsonl", "template": "templates/filtering.template.jsonl", "schema": "crates/harness/schemas/filtering.schema.json", "purpose": "confirmed-nullifier filtering rows"},
    {"path": "inclusion-candidates.jsonl", "template": "templates/inclusion-candidates.template.jsonl", "schema": "crates/harness/schemas/inclusion-candidates.schema.json", "purpose": "builder-visible encrypted candidate rows"},
    {"path": "inclusions.jsonl", "template": "templates/inclusions.template.jsonl", "schema": "crates/harness/schemas/inclusions.schema.json", "purpose": "canonical inclusion rows"}
  ],
  "claim_boundary": "Templates are not evidence. E10 paper claims require operator-produced rows, patched evidence_records_hash, final strict E1-E10 aggregation, rendered figures, and a complete audit."
}
EOF

cat >"${claim_checklist}" <<EOF
# E10 Claim Boundary Checklist

Before citing E10 in the paper, verify all items below from operator-produced
artifacts, not from templates or placeholders.

- The Reth capture range in \`source.json\` is contiguous and matches the first
  and last \`new-block\` rows in \`events.jsonl\`.
- The configured Reth MDBX directory passes the
  \`reth_db_canonical_access\` readiness check, not only the \`mdbx.dat\`
  marker check.
- The configured witness RPC passes the active readiness/preflight probe for
  \`eth_chainId\`, \`eth_blockNumber\`, and exact-block \`eth_getProof\`.
- \`GHOSTPOOL_E10_RPC_TIMEOUT\` is the timeout used by environment probe,
  readiness, prepare, final launcher, and operator preflight commands.
- \`source_command_hash\`, \`operator_transcript_hash\`, Reth DB fingerprint,
  witness RPC fingerprint, and submission endpoint fingerprint are nonempty
  sanitized provenance values copied from \`source-provenance.json\` after
  running \`compute-provenance.sh\` on the real operator command/config and raw
  sidecar/RPC transcript.
- \`evidence_records_hash\` is the value written by
  \`scripts/e10_live_submit_pack.sh\`, not a hand-filled placeholder.
- Prepare and live-submit rows share the same chain id, canonical anchor,
  \`nullifier\`, and \`tx_commit\`.
- \`steps.jsonl\` contains the four required ordered steps with positive
  elapsed time: exact-witness prepare, live submit, builder inclusion, and
  confirmation observation.
- \`witnesses.jsonl\` records \`provider_kind=Reth\` and the paper-preferred
  \`proof_mode=Sp1Compressed\` when claiming real proof-backend evidence.
- The final claim is allowed only after \`scripts/final_paper_suite.sh\`
  succeeds and \`scripts/audit_paper_goal_completion.sh\` reports
  \`status=complete\`.
EOF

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
- \`make-disposable-scalar.sh\`: writes one reusable disposable scalar to
  \`${signing_scalar_env}\` with address-only public metadata at
  \`${signing_scalar_public}\`.
- \`commands.sh\`: idempotent driver; it runs prepare-only when live-submit
  evidence is absent and runs the final strict aggregate/figures when patched
  live-submit evidence is present.
- \`compute-provenance.sh\`: hashes the operator command/config and raw
  sidecar/RPC transcript into source provenance fields without contacting RPC
  endpoints or creating evidence.
- \`pack-live-submit.sh\`: packages operator-produced lifecycle records into
  \`${patched_evidence}\`.
- \`required-inputs.json\`: exact required operator input filenames, templates,
  schema references, and evidence purpose.
- \`templates/\`: JSON/JSONL skeletons for the operator-produced input files.
- \`claim-boundary-checklist.md\`: paper-claim checklist for the E10 live path.
- \`handoff-manifest.json\`: machine-readable handoff metadata.

## Required Operator Inputs

- Read-only Reth MDBX database directory containing \`mdbx.dat\`; it must also
  pass \`ghostpool-harness measure reth-db-check\` canonical-header access via
  \`scripts/e10_readiness_report.sh\`.
- Witness JSON-RPC endpoint serving EIP-1898 \`eth_getProof\`.
  The readiness and operator preflight commands actively probe \`eth_chainId\`,
  \`eth_blockNumber\`, and exact-block \`eth_getProof\`; a reachable URL that
  cannot return an account proof is not E10-ready.
- RPC timeout for those probes through \`GHOSTPOOL_E10_RPC_TIMEOUT\`; keep the
  same value across environment probe, readiness, prepare, final launcher, and
  operator preflight commands.
- Disposable 32-byte secp256k1 signing scalar. Generate it with
  \`${make_scalar_sh}\` so prepare-only and final runs reuse the same scalar
  from \`${signing_scalar_env}\`, and never reuse it for funded accounts or
  production keys. The helper internally calls
  \`cargo run -q -p ghostpool-harness -- measure signing-scalar --output json\`
  and writes only address metadata to \`${signing_scalar_public}\`. Use
  \`--force\` only before any prepare/live-submit evidence has been produced
  with the old scalar.
- SP1 leaf ELF.
- Operator live-submit source, users, steps, events, txs, witnesses,
  replay-inputs, filtering, inclusion-candidates, and inclusions files.
- Operator command/config file at \`${operator_command_file}\` and raw transcript
  file or directory at \`${operator_transcript}\`; \`compute-provenance.sh\`
  writes \`${provenance_json}\`, whose \`source_json_fields\` must be copied
  into \`source.json\` before packaging.

The required operator files live under \`${suite_root}/operator\`. They may be
produced directly by the sidecar or created from the templates in
\`${templates_dir}\`, but copied templates are not evidence until every
placeholder has been replaced with real operator output.

## Sequence

\`\`\`text
source $(shell_quote "${env_template}")
$(shell_quote "${make_scalar_sh}")   # once per suite; writes the reusable disposable scalar env
source $(shell_quote "${env_template}")
$(shell_quote "${commands_sh}")   # preflight plus prepare-only when live-submit evidence is absent
$(shell_quote "${provenance_sh}")
$(shell_quote "${pack_sh}")
$(shell_quote "${commands_sh}")   # final strict aggregate, figures, and completion audit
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
    "make_disposable_scalar": "$(json_escape "${make_scalar_sh}")",
    "commands": "$(json_escape "${commands_sh}")",
    "compute_provenance": "$(json_escape "${provenance_sh}")",
    "pack_live_submit": "$(json_escape "${pack_sh}")",
    "readme": "$(json_escape "${readme}")",
    "required_inputs": "$(json_escape "${required_inputs}")",
    "claim_checklist": "$(json_escape "${claim_checklist}")",
    "templates_dir": "$(json_escape "${templates_dir}")",
    "signing_scalar_env": "$(json_escape "${signing_scalar_env}")",
    "signing_scalar_public": "$(json_escape "${signing_scalar_public}")"
  },
  "required_operator_inputs": [
    "source.json",
    "users.jsonl",
    "steps.jsonl",
    "events.jsonl",
    "txs.jsonl",
    "witnesses.jsonl",
    "replay-inputs.jsonl",
    "filtering.jsonl",
    "inclusion-candidates.jsonl",
    "inclusions.jsonl"
  ],
  "final_commands": [
    "$(json_escape "source $(shell_quote "${env_template}")")",
    "$(json_escape "$(shell_quote "${make_scalar_sh}")")",
    "$(json_escape "source $(shell_quote "${env_template}")")",
    "$(json_escape "$(shell_quote "${commands_sh}")")",
    "$(json_escape "$(shell_quote "${provenance_sh}")")",
    "$(json_escape "$(shell_quote "${pack_sh}")")",
    "$(json_escape "$(shell_quote "${commands_sh}")")"
  ],
  "claim_boundary": "handoff metadata only; paper E10 claims require real operator evidence, strict final aggregate, and complete audit"
}
EOF

echo "E10 operator handoff written: ${out}"
echo "Handoff manifest: ${manifest}"
