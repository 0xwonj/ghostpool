#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'USAGE'
Compute sanitized E10 operator provenance fields for source.json.

Usage:
  scripts/e10_operator_provenance.sh --command-file <file> --transcript <file-or-dir> --reth-db <dir> --witness-rpc <url> --submission-endpoint <url-or-label> [--out <json>]

Options:
  --command-file <file>          File containing the exact operator command/config.
  --transcript <file-or-dir>     Raw sidecar/RPC transcript file or directory.
  --reth-db <dir>                Read-only Reth MDBX database directory.
  --witness-rpc <url>            Witness JSON-RPC endpoint. Credentials/query are redacted.
  --submission-endpoint <value>  Submission endpoint URL or local sidecar label.
  --out <json>                   Output JSON. Default: stdout.
  -h, --help                     Show this help.

This helper only hashes operator-supplied files and sanitized endpoint labels.
It does not create E10 evidence, contact RPC endpoints, inspect private keys, or
replace the readiness DB-open/RPC probes.
USAGE
}

command_file=""
transcript=""
reth_db=""
witness_rpc=""
submission_endpoint=""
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
    --command-file)
      require_value "$1" "${2:-}"
      command_file="$2"
      shift 2
      ;;
    --transcript)
      require_value "$1" "${2:-}"
      transcript="$2"
      shift 2
      ;;
    --reth-db)
      require_value "$1" "${2:-}"
      reth_db="$2"
      shift 2
      ;;
    --witness-rpc)
      require_value "$1" "${2:-}"
      witness_rpc="$2"
      shift 2
      ;;
    --submission-endpoint)
      require_value "$1" "${2:-}"
      submission_endpoint="$2"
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

for required in command_file transcript reth_db witness_rpc submission_endpoint; do
  if [[ -z "${!required}" ]]; then
    echo "--${required//_/-} is required" >&2
    usage >&2
    exit 2
  fi
done

if [[ ! -r "${command_file}" || ! -f "${command_file}" ]]; then
  echo "--command-file must be a readable file: ${command_file}" >&2
  exit 2
fi

if [[ ! -e "${transcript}" ]]; then
  echo "--transcript must exist: ${transcript}" >&2
  exit 2
fi

if [[ ! -d "${reth_db}" ]]; then
  echo "--reth-db must be the MDBX database directory: ${reth_db}" >&2
  exit 2
fi

if [[ ! -r "${reth_db}/mdbx.dat" ]]; then
  echo "--reth-db must contain a readable mdbx.dat marker: ${reth_db}" >&2
  exit 2
fi

if command -v sha256sum >/dev/null 2>&1; then
  sha256_file() {
    sha256sum "$1" | awk '{print $1}'
  }
elif command -v shasum >/dev/null 2>&1; then
  sha256_file() {
    shasum -a 256 "$1" | awk '{print $1}'
  }
else
  echo "sha256sum or shasum is required" >&2
  exit 2
fi

file_size() {
  if stat -c '%s' "$1" >/dev/null 2>&1; then
    stat -c '%s' "$1"
  else
    stat -f '%z' "$1"
  fi
}

file_mtime() {
  if stat -c '%Y' "$1" >/dev/null 2>&1; then
    stat -c '%Y' "$1"
  else
    stat -f '%m' "$1"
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

canonical_path() {
  local path="$1"
  if [[ -d "${path}" ]]; then
    (cd "${path}" && pwd -P)
  else
    local dir
    dir="$(cd "$(dirname "${path}")" && pwd -P)"
    printf '%s/%s\n' "${dir}" "$(basename "${path}")"
  fi
}

sanitize_endpoint() {
  local endpoint="$1"
  local sanitized="${endpoint%%#*}"
  sanitized="${sanitized%%\?*}"
  printf '%s' "${sanitized}" | sed -E 's#(^[A-Za-z][A-Za-z0-9+.-]*://)[^/@]+@#\1#'
}

hash_text() {
  local text="$1"
  local tmp
  tmp="$(mktemp)"
  printf '%s' "${text}" >"${tmp}"
  sha256_file "${tmp}"
  rm -f "${tmp}"
}

hash_directory_manifest() {
  local dir="$1"
  local manifest="$2"
  local count=0
  local abs_dir
  abs_dir="$(canonical_path "${dir}")"
  while IFS= read -r -d '' file; do
    local rel
    local size
    local digest
    rel="${file#"${abs_dir}/"}"
    size="$(file_size "${file}")"
    digest="$(sha256_file "${file}")"
    printf '%s\t%s\t%s\n' "${digest}" "${size}" "${rel}" >>"${manifest}"
    count=$((count + 1))
  done < <(find "${abs_dir}" -type f -print0 | sort -z)
  if [[ "${count}" -eq 0 ]]; then
    echo "--transcript directory contains no files: ${dir}" >&2
    exit 2
  fi
  printf '%s' "${count}"
}

generated_at="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
command_abs="$(canonical_path "${command_file}")"
reth_abs="$(canonical_path "${reth_db}")"
mdbx_marker="${reth_abs}/mdbx.dat"
witness_sanitized="$(sanitize_endpoint "${witness_rpc}")"
submission_sanitized="$(sanitize_endpoint "${submission_endpoint}")"

source_command_hash="0x$(sha256_file "${command_abs}")"
reth_path_hash="0x$(hash_text "${reth_abs}")"
reth_marker_size="$(file_size "${mdbx_marker}")"
reth_marker_mtime="$(file_mtime "${mdbx_marker}")"
witness_endpoint_hash="0x$(hash_text "${witness_sanitized}")"
submission_endpoint_hash="0x$(hash_text "${submission_sanitized}")"

tmp_files=()
cleanup() {
  rm -f "${tmp_files[@]}"
}
trap cleanup EXIT

if [[ -d "${transcript}" ]]; then
  transcript_abs="$(canonical_path "${transcript}")"
  transcript_manifest="$(mktemp)"
  tmp_files+=("${transcript_manifest}")
  transcript_file_count="$(hash_directory_manifest "${transcript_abs}" "${transcript_manifest}")"
  operator_transcript_hash="0x$(sha256_file "${transcript_manifest}")"
  transcript_kind="directory-manifest"
elif [[ -r "${transcript}" && -f "${transcript}" ]]; then
  transcript_abs="$(canonical_path "${transcript}")"
  transcript_file_count=1
  operator_transcript_hash="0x$(sha256_file "${transcript_abs}")"
  transcript_kind="file"
else
  echo "--transcript must be a readable file or directory: ${transcript}" >&2
  exit 2
fi

reth_database_fingerprint="reth-db:path-sha256=${reth_path_hash}:mdbx-size=${reth_marker_size}:mdbx-mtime=${reth_marker_mtime}"
witness_rpc_fingerprint="witness-rpc:endpoint-sha256=${witness_endpoint_hash}:sanitized=${witness_sanitized}"
submission_endpoint_fingerprint="submission:endpoint-sha256=${submission_endpoint_hash}:sanitized=${submission_sanitized}"

output_tmp=""
if [[ -n "${out}" ]]; then
  mkdir -p "$(dirname "${out}")"
  output_tmp="$(mktemp "$(dirname "${out}")/.provenance.tmp.XXXXXX")"
  tmp_files+=("${output_tmp}")
else
  output_tmp="$(mktemp)"
  tmp_files+=("${output_tmp}")
fi

{
  printf '{\n'
  printf '  "schema_version": 1,\n'
  printf '  "generated_at": "%s",\n' "$(json_escape "${generated_at}")"
  printf '  "source_json_fields": {\n'
  printf '    "source_command_hash": "%s",\n' "${source_command_hash}"
  printf '    "operator_transcript_hash": "%s",\n' "${operator_transcript_hash}"
  printf '    "reth_database_fingerprint": "%s",\n' "$(json_escape "${reth_database_fingerprint}")"
  printf '    "witness_rpc_fingerprint": "%s",\n' "$(json_escape "${witness_rpc_fingerprint}")"
  printf '    "submission_endpoint_fingerprint": "%s"\n' "$(json_escape "${submission_endpoint_fingerprint}")"
  printf '  },\n'
  printf '  "inputs": {\n'
  printf '    "command_file": "%s",\n' "$(json_escape "${command_abs}")"
  printf '    "transcript": "%s",\n' "$(json_escape "${transcript_abs}")"
  printf '    "transcript_kind": "%s",\n' "$(json_escape "${transcript_kind}")"
  printf '    "transcript_file_count": %s,\n' "${transcript_file_count}"
  printf '    "reth_db": "%s",\n' "$(json_escape "${reth_abs}")"
  printf '    "reth_mdbx_marker": "%s",\n' "$(json_escape "${mdbx_marker}")"
  printf '    "witness_rpc_sanitized": "%s",\n' "$(json_escape "${witness_sanitized}")"
  printf '    "submission_endpoint_sanitized": "%s"\n' "$(json_escape "${submission_sanitized}")"
  printf '  },\n'
  printf '  "claim_boundary": "copy source_json_fields into source.json; this helper hashes operator-supplied provenance files but does not create E10 evidence or replace readiness probes"\n'
  printf '}\n'
} >"${output_tmp}"

if [[ -n "${out}" ]]; then
  mv "${output_tmp}" "${out}"
  echo "E10 operator provenance written: ${out}"
else
  cat "${output_tmp}"
fi
