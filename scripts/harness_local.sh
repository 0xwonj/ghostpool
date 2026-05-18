#!/usr/bin/env bash
set -euo pipefail

cargo run -p ghostpool-harness -- \
  --backend local-synthetic \
  --scenario local-stream \
  --blocks "${HARNESS_BLOCKS:-3}" \
  --users "${HARNESS_USERS:-generated:2}" \
  --txs-per-block "${HARNESS_TXS_PER_BLOCK:-1}" \
  --builder-capacity "${HARNESS_BUILDER_CAPACITY:-1}" \
  --prover insecure-native \
  --out "${HARNESS_OUT:-target/harness/local-stream}"
