#!/usr/bin/env bash
set -euo pipefail

cargo run -p ghostpool-harness -- \
  --backend local-synthetic \
  --scenario encrypted-tx \
  --workload single-tx \
  --prover insecure-native \
  --out "${HARNESS_OUT:-target/harness/local-production-like}"
