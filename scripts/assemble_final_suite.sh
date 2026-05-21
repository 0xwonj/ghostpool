#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'USAGE'
Assemble the current paper suite root from existing validated artifacts.

Usage:
  scripts/assemble_final_suite.sh [options]

Options:
  --base-root <dir>  Existing combined E1-E9 root with stale E5 rows.
                    Default: target/eval/combined-e1-e9-plus-e5-28ee3c9-20260520
  --e3-root <dir>   Optional refreshed E3 root to inject. When set, base E3
                    rows are skipped and all runs under this root are copied.
  --e5-root <dir>   Refreshed E5 root to inject.
                    Default: target/eval/e5-combined-refresh-85fb5a7-20260521
  --out <dir>       Output suite root.
                    Default: target/eval/final-suite-ready-e10-<utc>
  --aggregate       Run a strict pre-E10 aggregate after assembly.
  --physical-copy   Copy artifact files instead of hardlinking them.
  -h, --help        Show this help.

The script does not fabricate E10. It creates a suite root containing current
E1-E9 local evidence plus refreshed E5 evidence, ready for:

  GHOSTPOOL_E10_SUITE_ROOT=<out> scripts/e10_operator_run.sh

After E10 is imported, run the final fail-closed aggregate with
--paper-admission strict --require-complete-suite.
USAGE
}

base_root="target/eval/combined-e1-e9-plus-e5-28ee3c9-20260520"
e3_root=""
e5_root="target/eval/e5-combined-refresh-85fb5a7-20260521"
out_root=""
aggregate=0
copy_mode="hardlink"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --base-root)
      base_root="${2:-}"
      shift 2
      ;;
    --e3-root)
      e3_root="${2:-}"
      shift 2
      ;;
    --e5-root)
      e5_root="${2:-}"
      shift 2
      ;;
    --out)
      out_root="${2:-}"
      shift 2
      ;;
    --aggregate)
      aggregate=1
      shift
      ;;
    --physical-copy)
      copy_mode="copy"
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

if [[ -z "${out_root}" ]]; then
  out_root="target/eval/final-suite-ready-e10-$(date -u +%Y%m%dT%H%M%SZ)"
fi

require_runs_dir() {
  local label="$1"
  local root="$2"
  if [[ -z "${root}" || ! -d "${root}/runs" ]]; then
    echo "${label} must contain a runs/ directory: ${root}" >&2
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

require_runs_dir "--base-root" "${base_root}"
if [[ -n "${e3_root}" ]]; then
  require_runs_dir "--e3-root" "${e3_root}"
fi
require_runs_dir "--e5-root" "${e5_root}"

if [[ -e "${out_root}" ]]; then
  echo "--out already exists; choose a new suite root: ${out_root}" >&2
  exit 2
fi

mkdir -p "${out_root}/runs"

copy_run() {
  local source="$1"
  local dest="${out_root}/runs/$(basename "${source}")"
  if [[ -e "${dest}" ]]; then
    echo "duplicate run directory while assembling suite: ${dest}" >&2
    exit 2
  fi
  if [[ "${copy_mode}" == "hardlink" ]]; then
    cp -al "${source}" "${dest}" 2>/dev/null || cp -a "${source}" "${dest}"
  else
    cp -a "${source}" "${dest}"
  fi
}

count_dirs() {
  find "$1" -mindepth 1 -maxdepth 1 -type d | wc -l | tr -d ' '
}

non_e5_count=0
base_e3_skipped=0
stale_e5_skipped=0
for run_dir in "${base_root}"/runs/*; do
  [[ -d "${run_dir}" ]] || continue
  run_name="$(basename "${run_dir}")"
  if [[ "${run_name}" == e5-* ]]; then
    stale_e5_skipped=$((stale_e5_skipped + 1))
    continue
  fi
  if [[ -n "${e3_root}" && "${run_name}" == e3-* ]]; then
    base_e3_skipped=$((base_e3_skipped + 1))
    continue
  fi
  copy_run "${run_dir}"
  non_e5_count=$((non_e5_count + 1))
done

e3_count=0
if [[ -n "${e3_root}" ]]; then
  for run_dir in "${e3_root}"/runs/*; do
    [[ -d "${run_dir}" ]] || continue
    copy_run "${run_dir}"
    e3_count=$((e3_count + 1))
  done
fi

e5_count=0
for run_dir in "${e5_root}"/runs/*; do
  [[ -d "${run_dir}" ]] || continue
  copy_run "${run_dir}"
  e5_count=$((e5_count + 1))
done

total_count="$(count_dirs "${out_root}/runs")"
generated_at="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

assembly_manifest="${out_root}/assembly-manifest.json"
assembly_manifest_tmp="$(mktemp "${out_root}/.assembly-manifest.json.tmp.XXXXXX")"
trap 'rm -f "${assembly_manifest_tmp}"' EXIT
{
  printf '{\n'
  printf '  "schema_version": 1,\n'
  printf '  "generated_at": "%s",\n' "$(json_escape "${generated_at}")"
  printf '  "base_root": "%s",\n' "$(json_escape "${base_root}")"
  if [[ -n "${e3_root}" ]]; then
    printf '  "e3_root": "%s",\n' "$(json_escape "${e3_root}")"
  else
    printf '  "e3_root": null,\n'
  fi
  printf '  "e5_root": "%s",\n' "$(json_escape "${e5_root}")"
  printf '  "out_root": "%s",\n' "$(json_escape "${out_root}")"
  printf '  "non_e5_runs_copied": %s,\n' "${non_e5_count}"
  printf '  "base_e3_runs_skipped": %s,\n' "${base_e3_skipped}"
  printf '  "refreshed_e3_runs_copied": %s,\n' "${e3_count}"
  printf '  "stale_e5_runs_skipped": %s,\n' "${stale_e5_skipped}"
  printf '  "refreshed_e5_runs_copied": %s,\n' "${e5_count}"
  printf '  "total_runs": %s,\n' "${total_count}"
  printf '  "copy_mode": "%s",\n' "$(json_escape "${copy_mode}")"
  printf '  "e10_status": "missing-operator-evidence",\n'
  printf '  "next_e10_command": "%s",\n' "$(json_escape "GHOSTPOOL_E10_SUITE_ROOT=${out_root} scripts/e10_operator_run.sh")"
  printf '  "next_final_suite_command": "%s",\n' "$(json_escape "scripts/final_paper_suite.sh --suite-root ${out_root}")"
  printf '  "operator_handoff_command": "%s",\n' "$(json_escape "scripts/e10_operator_handoff.sh --suite-root ${out_root}")"
  printf '  "completion_audit_command": "%s",\n' "$(json_escape "scripts/audit_paper_goal_completion.sh --suite-root ${out_root}")"
  printf '  "final_aggregate_command": "%s"\n' "$(json_escape "cargo run -p ghostpool-harness -- aggregate ${out_root} --suite --paper-admission strict --require-complete-suite --out ${out_root}/aggregate-strict-final")"
  printf '}\n'
} >"${assembly_manifest_tmp}"
mv -f "${assembly_manifest_tmp}" "${assembly_manifest}"
trap - EXIT

cat >"${out_root}/README.md" <<EOF
# Final Suite Root Ready For E10

Generated at: ${generated_at}

This suite root contains the currently available local paper evidence:

- ${non_e5_count} non-E5 runs copied from \`${base_root}\`
- ${base_e3_skipped} base E3 runs skipped from that root
- ${e3_count} refreshed E3 runs copied from \`${e3_root:-<none>}\`
- ${stale_e5_skipped} stale E5 runs skipped from that root
- ${e5_count} refreshed E5 runs copied from \`${e5_root}\`
- ${total_count} total runs before E10
- copy mode: ${copy_mode}

E10 is intentionally not fabricated here. To complete the suite, run:

\`\`\`text
scripts/e10_operator_handoff.sh --suite-root ${out_root}
\`\`\`

\`\`\`text
scripts/final_paper_suite.sh --suite-root ${out_root}
\`\`\`

The lower-level E10 operator wrapper can also be run directly:

\`\`\`text
GHOSTPOOL_E10_SUITE_ROOT=${out_root} scripts/e10_operator_run.sh
\`\`\`

Then run the fail-closed final aggregate:

\`\`\`text
cargo run -p ghostpool-harness -- aggregate ${out_root} --suite --paper-admission strict --require-complete-suite --out ${out_root}/aggregate-strict-final
\`\`\`

Audit full-goal completion with:

\`\`\`text
scripts/audit_paper_goal_completion.sh --suite-root ${out_root}
\`\`\`
EOF

echo "assembled suite root: ${out_root}"
echo "non-E5 copied: ${non_e5_count}"
echo "base E3 skipped: ${base_e3_skipped}"
echo "refreshed E3 copied: ${e3_count}"
echo "stale E5 skipped: ${stale_e5_skipped}"
echo "refreshed E5 copied: ${e5_count}"
echo "total runs: ${total_count}"

if [[ "${aggregate}" -eq 1 ]]; then
  cargo run -p ghostpool-harness -- aggregate "${out_root}" \
    --suite \
    --paper-admission strict \
    --out "${out_root}/aggregate-strict-pre-e10"
fi
