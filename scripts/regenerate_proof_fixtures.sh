#!/usr/bin/env bash
# Regenerate the committed real-SP1 proof fixtures consumed by the CI job
# `cargo test -p ghostpool-verifier-backends --features sp1 --test proof_fixtures`.
#
# Proof GENERATION is the expensive half of the pipeline: it peaks around 40 GB
# of memory and the Groth16 wrap needs a running Docker daemon (sp1-gnark). That
# is why it is manual and local, while VERIFICATION of the resulting fixtures is
# cheap and runs in CI on every push.
#
# Run this whenever the guest program or the statement relation changes: the
# fixtures pin the program verifying key, so a changed relation makes
# `groth16_fixture_verifies` fail until the fixtures are regenerated.
set -euo pipefail

usage() {
  cat <<'USAGE'
Regenerate the committed SP1 proof fixtures.

Usage:
  bash scripts/regenerate_proof_fixtures.sh

Environment:
  GHOSTPOOL_SP1_LEAF_ELF   Guest ELF path. Default: target/sp1/ghostpool-sp1-leaf
  ALLOW_DIRTY=1            Permit a dirty tracked worktree (provenance will say so)

Requirements:
  - a built guest ELF (`cargo prove build --locked -p ghostpool-sp1-leaf-guest \
      --elf-name ghostpool-sp1-leaf --output-directory target/sp1 \
      --rustflags=-Cjump-tables=no`)
  - a running Docker daemon for the Groth16 wrap
  - roughly 40 GB of available memory
USAGE
}

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
  usage
  exit 0
fi

repo_root="$(git rev-parse --show-toplevel)"
cd "${repo_root}"

elf="${GHOSTPOOL_SP1_LEAF_ELF:-target/sp1/ghostpool-sp1-leaf}"
fixture_dir="crates/verifier-backends/tests/fixtures"

if [[ ! -f "${elf}" ]]; then
  echo "missing guest ELF: ${elf}" >&2
  echo "build it with cargo prove (see --help)" >&2
  exit 1
fi
# cargo runs the test binary with the crate directory as its cwd, so the ELF
# path handed to it must be absolute.
elf="$(realpath "${elf}")"

dirty=false
if [[ -n "$(git status --short --untracked-files=no)" ]]; then
  dirty=true
  if [[ "${ALLOW_DIRTY:-0}" != "1" ]]; then
    echo "refusing to generate fixtures from a dirty tracked worktree" >&2
    echo "commit your changes, or set ALLOW_DIRTY=1 to record provenance as dirty" >&2
    exit 1
  fi
fi

if ! docker info >/dev/null 2>&1; then
  echo "Docker daemon is not running; the Groth16 wrap will fail" >&2
  echo "start it with: sudo systemctl start docker" >&2
  exit 1
fi

commit="$(git rev-parse HEAD)"
elf_hash="$(sha256sum "${elf}" | awk '{print $1}')"
generated_at="$(date -u +%Y%m%dT%H%M%SZ)"
sp1_version="$(cargo prove --version 2>/dev/null | head -n1 || echo unknown)"

echo "regenerating proof fixtures"
echo "  commit:   ${commit} (dirty=${dirty})"
echo "  elf:      ${elf}"
echo "  elf hash: ${elf_hash}"

export GHOSTPOOL_SP1_LEAF_ELF="${elf}"
cargo test --release -p ghostpool-prover-backends --features sp1 \
  --test sp1_production regenerate_proof_fixtures -- --ignored --nocapture

mkdir -p "${fixture_dir}"
for mode in compressed groth16; do
  cat >"${fixture_dir}/${mode}.meta.json" <<EOF
{
  "mode": "${mode}",
  "git_commit": "${commit}",
  "git_dirty": ${dirty},
  "guest_elf_sha256": "${elf_hash}",
  "sp1_toolchain": "${sp1_version}",
  "generated_at_utc": "${generated_at}",
  "generated_on": "$(uname -sm)"
}
EOF
done

echo
echo "fixtures written to ${fixture_dir}:"
ls -lh "${fixture_dir}"
echo
echo "verify them with:"
echo "  cargo test -p ghostpool-verifier-backends --features sp1 --test proof_fixtures"
