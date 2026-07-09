#!/usr/bin/env bash
set -euo pipefail

cargo run -p ghostpool-harness -- \
  run local-stream \
  --backend local-synthetic \
  --profile "${HARNESS_PROFILE:-evidence}" \
  --artifact-mode "${HARNESS_ARTIFACT_MODE:-full}" \
  --blocks "${HARNESS_BLOCKS:-3}" \
  --users "${HARNESS_USERS:-generated:2}" \
  --txs-per-block "${HARNESS_TXS_PER_BLOCK:-1}" \
  --builder-capacity "${HARNESS_BUILDER_CAPACITY:-1}" \
  --prover-mode fixture \
  --proof-backend insecure-native \
  --out "${HARNESS_OUT:-target/eval/local-stream}"
