#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'USAGE'
Reproduce the GhostPool SP1 measurements.

Usage:
  bash scripts/reproduce.sh

Environment:
  SP1_MEASURE_CONFIG          Config path. Default: configs/harness/sp1-reproducible-measurements.toml
  SP1_MEASURE_OUT             Output root. Default: target/sp1-measurements/repro-<commit>-<utc>
  GHOSTPOOL_SP1_LEAF_ELF      SP1 leaf ELF path. Default: target/sp1/ghostpool-sp1-leaf
  BUILD_SP1_ELF               always|auto|never. Default: always
  ALLOW_DIRTY                 Set to 1 to run on a dirty git tree. Default: 0
  UV_CACHE_DIR                uv cache path. Default: target/uv-cache
  MPLCONFIGDIR                Matplotlib config path. Default: target/matplotlib-cache

Outputs:
  <out>/run/metrics.csv       Raw metric rows
  <out>/run/report.md         Harness report
  <out>/sp1-measurements-summary.md   Four headline measurements
  <out>/sp1-measurements-summary.json Machine-readable headline rows
  <out>/rendered-figures/*.png Rendered figure PNGs
  <out>/environment.txt       Tool versions, git state, ELF hash
USAGE
}

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
  usage
  exit 0
fi

repo_root="$(git rev-parse --show-toplevel)"
cd "${repo_root}"

config="${SP1_MEASURE_CONFIG:-configs/harness/sp1-reproducible-measurements.toml}"
commit="$(git rev-parse --short HEAD)"
stamp="$(date -u +%Y%m%dT%H%M%SZ)"
out="${SP1_MEASURE_OUT:-target/sp1-measurements/repro-${commit}-${stamp}}"
elf="${GHOSTPOOL_SP1_LEAF_ELF:-target/sp1/ghostpool-sp1-leaf}"
build_sp1_elf="${BUILD_SP1_ELF:-always}"
allow_dirty="${ALLOW_DIRTY:-0}"
export UV_CACHE_DIR="${UV_CACHE_DIR:-target/uv-cache}"
export MPLCONFIGDIR="${MPLCONFIGDIR:-target/matplotlib-cache}"

if [[ ! -f "${config}" ]]; then
  echo "missing measurement config: ${config}" >&2
  exit 2
fi

if [[ "${allow_dirty}" != "1" && -n "$(git status --short --untracked-files=normal)" ]]; then
  echo "git tree is dirty; commit/stash changes or rerun with ALLOW_DIRTY=1" >&2
  git status --short >&2
  exit 2
fi

for tool in cargo python3 uv; do
  if ! command -v "${tool}" >/dev/null 2>&1; then
    echo "missing required tool: ${tool}" >&2
    exit 2
  fi
done

if ! cargo prove --version >/dev/null 2>&1; then
  echo "missing required SP1 tool: cargo prove" >&2
  exit 2
fi

case "${build_sp1_elf}" in
  auto|always|never) ;;
  *)
    echo "BUILD_SP1_ELF must be auto, always, or never" >&2
    exit 2
    ;;
esac

mkdir -p "${out}"
exec > >(tee "${out}/reproduce.log") 2>&1

echo "GhostPool SP1 measurement reproduction"
echo "repo: ${repo_root}"
echo "config: ${config}"
echo "out: ${out}"
echo "commit: ${commit}"

need_build=0
if [[ "${build_sp1_elf}" == "always" ]]; then
  need_build=1
elif [[ "${build_sp1_elf}" == "auto" && ! -r "${elf}" ]]; then
  need_build=1
fi

if [[ "${need_build}" == "1" ]]; then
  echo "building SP1 leaf ELF at ${elf}"
  mkdir -p "$(dirname "${elf}")"
  if [[ -f Cargo.lock ]]; then
    cargo prove build --locked \
      -p ghostpool-sp1-leaf-guest \
      --elf-name "$(basename "${elf}")" \
      --output-directory "$(dirname "${elf}")" \
      --rustflags=-Cjump-tables=no
  else
    echo "Cargo.lock is not tracked/present; building without --locked"
    cargo prove build \
      -p ghostpool-sp1-leaf-guest \
      --elf-name "$(basename "${elf}")" \
      --output-directory "$(dirname "${elf}")" \
      --rustflags=-Cjump-tables=no
  fi
fi

if [[ ! -r "${elf}" ]]; then
  echo "SP1 leaf ELF is not readable: ${elf}" >&2
  exit 2
fi

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

elf_hash="$(sha256_file "${elf}")"
export GHOSTPOOL_SP1_LEAF_ELF="${elf}"

cp "${config}" "${out}/config.toml"

{
  echo "git_commit=$(git rev-parse HEAD)"
  echo "git_dirty=$(if [[ -n "$(git status --short --untracked-files=normal)" ]]; then echo true; else echo false; fi)"
  echo "utc_start=${stamp}"
  echo "config=${config}"
  echo "sp1_elf=${elf}"
  echo "sp1_elf_sha256=${elf_hash}"
  echo
  echo "hostname=$(hostname 2>/dev/null || echo unknown)"
  echo "kernel=$(uname -sr 2>/dev/null || echo unknown)"
  echo "cpu_model=$(LC_ALL=C lscpu 2>/dev/null | sed -n 's/^Model name:[[:space:]]*//p' | head -n1)"
  echo "cpu_cores=$(nproc 2>/dev/null || echo unknown)"
  echo "cpu_governor=$(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor 2>/dev/null || echo unknown)"
  echo "mem_total_kb=$(sed -n 's/^MemTotal:[[:space:]]*//p' /proc/meminfo 2>/dev/null || echo unknown)"
  echo
  cargo --version
  rustc -Vv
  cargo prove --version
  python3 --version
} >"${out}/environment.txt"

plan="${out}/plan.json"
run_root="${out}/run"
figures="${out}/figures"
rendered_figures="${out}/rendered-figures"

cargo run --release -p ghostpool-harness --features sp1 -- \
  plan "${config}" --out "${plan}"
cargo run --release -p ghostpool-harness --features sp1 -- \
  run "${plan}" --out "${run_root}"
cargo run --release -p ghostpool-harness --features sp1 -- \
  report "${run_root}" --out "${out}/report.md"
cargo run --release -p ghostpool-harness --features sp1 -- \
  figure-inputs "${run_root}" --out "${figures}"
uv run --locked python scripts/render_harness_figures.py \
  --input "${figures}" \
  --out "${rendered_figures}" \
  --format png

python3 - "${run_root}/metrics.csv" "${out}/sp1-measurements-summary.md" "${out}/sp1-measurements-summary.json" "${commit}" "${elf_hash}" <<'PY'
import csv
import json
import sys

metrics_path, md_path, json_path, commit, elf_hash = sys.argv[1:]

headline = {
    ("bandwidth-overhead", "envelope_bytes"): "size",
    ("bandwidth-overhead", "proof_bytes"): "size",
    ("bandwidth-overhead", "baseline_signed_tx_bytes"): "size",
    ("proof-cost", "prove_time_per_sample_ms"): "proving time",
    ("proof-cost", "prove_p50_ms"): "proving time",
    ("proof-cost", "prove_p95_ms"): "proving time",
    ("proof-cost", "prove_p99_ms"): "proving time",
    ("proof-cost", "prove_max_ms"): "proving time",
    # verify latency percentiles are per-invocation service time; the
    # wall-ms-per-invocation metric is inverse throughput, not latency, so it is
    # intentionally excluded from the latency headline.
    ("verifier-throughput", "verify_p50_ms"): "verification time",
    ("verifier-throughput", "verify_p95_ms"): "verification time",
    ("verifier-throughput", "verify_p99_ms"): "verification time",
    ("verifier-throughput", "verify_max_ms"): "verification time",
    ("verifier-throughput", "verifier_throughput_per_sec"): "verifier throughput",
}
dimension_columns = [
    "metric_family",
    "input_proof_mode",
    "input_workers",
    "bandwidth_source",
    "input_manifest_hash",
]
category_order = {
    "size": 0,
    "proving time": 1,
    "verification time": 2,
    "verifier throughput": 3,
}

rows = []
with open(metrics_path, newline="", encoding="utf-8") as handle:
    for row in csv.DictReader(handle):
        family = row.get("metric_family", "")
        metric = row["metric"]
        category = headline.get((family, metric))
        if category is None:
            continue
        dimensions = {
            column: row[column]
            for column in dimension_columns
            if column in row and row[column]
        }
        rows.append(
            {
                "category": category,
                "metric": metric,
                "value": float(row["value"]),
                "unit": row["unit"],
                "run_id": row["run_id"],
                "dimensions": dimensions,
            }
        )

rows.sort(
    key=lambda row: (
        category_order.get(row["category"], 99),
        row["dimensions"].get("input_workers", ""),
        row["metric"],
    )
)

with open(json_path, "w", encoding="utf-8") as handle:
    json.dump(
        {
            "scope": "local-synthetic proof-corpus measurement with SP1 compressed PoC backend",
            "git_commit": commit,
            "sp1_elf_sha256": elf_hash,
            "metrics": rows,
        },
        handle,
        indent=2,
        sort_keys=True,
    )
    handle.write("\n")

with open(md_path, "w", encoding="utf-8") as handle:
    handle.write("# GhostPool SP1 Measurement Summary\n\n")
    handle.write(
        "Scope: local-synthetic proof-corpus measurement with the SP1 compressed PoC backend. "
        "SP1 compressed is measured as a cost-profile backend, not claimed as production-admission ZK. "
        "Timings are host-dependent; this script fixes the code, config, seed, and SP1 ELF hash for reruns.\n\n"
    )
    handle.write(f"- git commit: `{commit}`\n")
    handle.write(f"- SP1 ELF sha256: `{elf_hash}`\n")
    handle.write(f"- raw metrics: `{metrics_path}`\n\n")
    handle.write("| category | metric | value | unit | dimensions |\n")
    handle.write("| --- | --- | ---: | --- | --- |\n")
    for row in rows:
        dims = ", ".join(f"{key}={value}" for key, value in row["dimensions"].items())
        handle.write(
            f"| {row['category']} | `{row['metric']}` | {row['value']:.6g} | "
            f"{row['unit']} | {dims} |\n"
        )
PY

echo
echo "measurement output: ${out}"
echo "summary: ${out}/sp1-measurements-summary.md"
echo "figures: ${out}/rendered-figures/*.png"
