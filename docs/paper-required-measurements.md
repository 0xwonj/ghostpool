# GhostPool Paper Required Measurements

Status: evaluation-scope draft for the simplified paper harness.

This document defines the measurement set needed for a security-conference
GhostPool paper. It intentionally avoids numbered experiment labels. The new
harness should be organized around reusable execution and measurement
components; paper figures should be thin recipes over the datasets produced by
those components.

This document is not a harness architecture. It is the input to one.

## Paper Thesis

The paper's evaluation should support one narrow thesis:

> Encrypted mempools need private admission, not only encrypted payloads.
> GhostPool hides sender and nonce during admission while preserving DoS-aware
> account-slot validation through root-bound proofs and a shared nullifier
> namespace.

The paper should not try to prove that GhostPool is a complete private mempool,
a full Ethereum transaction-pool replacement, a builder-privacy system, a MEV
solution, or a complete future-transaction design.

## Claim Support Classes

Not every paper claim needs a benchmark. Separate the paper support into three
classes.

### Analysis Only

These claims are primarily supported by motivation, protocol design, and
security analysis:

- payload encryption alone does not hide admission metadata;
- sender and nonce are identity-critical admission metadata;
- hiding sender and nonce without replacement causes validation blindness;
- a root-bound proof can replace public account-state admission checks;
- the base construction supports private head-of-line admission, not arbitrary
  private queued transactions;
- fee/gas privacy, builder privacy, network-origin privacy, MEV prevention,
  account abstraction, and full txpool replacement are out of scope.

### Small Demo Or Table

These items need a concrete trace, table, or short example, but not a full
benchmark campaign:

- which fields are visible to validators, gossip observers, builders, clients,
  and witness providers;
- one same-slot conflict example showing nullifier-based duplicate detection
  without public sender or nonce;
- one mixed encrypted/plaintext-compatible nullifier example inside a closed
  GhostPool admission domain;
- one reorg or pruning example showing that confirmed nullifiers are retained,
  rolled back, and filtered through the same store;
- one integration-boundary table distinguishing local synthetic, recorded, and
  Reth/devnet evidence.

### Full Measurements

These are the measurements that should produce real datasets and paper figures.
They are the minimum full-measurement set.

## Full Measurement Set

### Proof Cost

Question:

> How expensive is it for a user to create a GhostPool admission proof, and how
> large is the resulting proof artifact?

Supports:

- practical user-side cost;
- proof-size input for bandwidth overhead;
- cost model input for any end-to-end latency discussion.

Run shape:

- fixed admission statement shape matching the implemented prototype;
- representative witness and envelope inputs;
- real prover backend when available;
- 100 to 1000 samples, depending on backend cost and paper deadline.

Metrics:

- proving latency p50, p90, p95, p99, max;
- proof size;
- public input size;
- failure count;
- backend identity.

Likely paper output:

- proof-generation latency CDF;
- proof-size table.

Do not claim:

- production-admission ZK completion unless the backend is actually
  admission-grade;
- network or txpool performance from this measurement alone.

### Verifier Throughput

Question:

> How many GhostPool admission proofs can validators verify per unit time, and
> how does verification latency change with parallelism?

Supports:

- validator-side practicality;
- calibration source for admission-load measurements;
- separation between proof-system cost and mempool data-structure cost.

Run shape:

- persisted proof corpus;
- concurrency sweep such as 1, 2, 4, and 8 workers;
- repeated verifier invocations over the corpus;
- real verifier backend when available.

Metrics:

- verify latency p50, p90, p95, p99;
- verifier throughput;
- worker count;
- unique proof count;
- total verifier invocations;
- error count.

Likely paper output:

- verification throughput vs worker count;
- verification latency distribution.

Do not claim:

- that repeated proof-corpus verification means every large synthetic envelope
  had a unique real proof;
- prover cost or full admission latency from verifier results alone.

### Admission Under Load

Question:

> Does private admission remain operational under transaction-pool pressure when
> measured verifier cost is included or conservatively modeled?

Supports:

- the main systems claim that GhostPool is not just a proof wrapper;
- throughput, backlog, inclusion delay, and candidate selection behavior under
  realistic pressure;
- comparison between fixture, calibrated, and real verifier modes where
  available.

Run shape:

- local synthetic or recorded environment;
- steady and near-saturation arrival rates;
- pool sizes such as 1k, 10k, and 100k where feasible;
- builder capacity below, near, and above arrival pressure;
- verifier cost source selected from fixture, calibrated distribution, modeled
  queue, and real/proof-corpus replay where feasible;
- finite verifier worker counts.

Metrics:

- submitted, admitted, rejected, selected, included, confirmed counts;
- throughput;
- backlog over time;
- pool size over time;
- admission latency;
- verifier queue wait and service time;
- inclusion delay;
- candidate snapshot latency;
- confirmation-filtering latency;
- memory footprint if cheap to collect.

Likely paper output:

- throughput vs arrival pressure;
- backlog over time;
- inclusion delay distribution;
- calibrated verifier comparison against fixture baseline.

Do not claim:

- live Ethereum txpool behavior from a local synthetic run;
- 100k real-proof admission unless every envelope truly used a matching real
  proof;
- payload-builder integration without a matching adapter path.

### Invalid Workload Robustness

Question:

> Are invalid, stale, duplicate, underpriced, malformed, or conflicting
> submissions rejected at the right boundary without polluting builder-visible
> candidate selection?

Supports:

- DoS-aware admission claim;
- validation-blindness motivation;
- evidence that the nullifier and public policy checks preserve resource
  boundaries even when sender and nonce are hidden.

Run shape:

- valid baseline traffic plus invalid mixes;
- invalid fractions such as 1%, 10%, 50%, and 90%;
- duplicate same-slot submissions;
- stale anchors;
- insufficient replacement or underpriced submissions;
- malformed ciphertext or invalid proof submissions;
- hot-account pressure where feasible.

Metrics:

- rejection counts by reason;
- pre-proof vs post-proof rejection counts;
- reject latency by reason;
- valid transaction latency under attack;
- avoided verifier work;
- builder-visible candidate pollution count.

Likely paper output:

- rejection reason breakdown;
- valid latency under invalid traffic;
- avoided verifier work by rejection class.

Do not claim:

- live network DoS resistance from local synthetic traffic;
- positive ZK evidence from fixture invalid-proof behavior.

### Bandwidth Overhead

Question:

> What per-transaction bandwidth and artifact overhead does GhostPool add?

Supports:

- practical deployment cost;
- comparison against ordinary plaintext and encrypted-payload-only baselines;
- proof-cost interpretation.

Run shape:

- offline or harness measurement over representative envelopes;
- measured proof backend artifacts where available;
- optional variants by statement size or proof backend.

Metrics:

- full envelope byte size;
- ciphertext byte size;
- proof byte size;
- public input byte size;
- builder-visible candidate byte size;
- confirmed-nullifier artifact byte size;
- optional opened-payload diagnostic size.

Likely paper output:

- byte-size breakdown table;
- size distribution by backend or statement variant.

Do not claim:

- network propagation overhead unless a real network experiment exists;
- backend-independent proof-size conclusions.

## Required Small Demos And Tables

The following should be produced by the harness or by a lightweight analysis
script, but they should not become separate benchmark campaigns.

### Visibility Boundary Table

Shows which actor sees which fields at admission time.

Required columns:

- actor;
- visible fields;
- hidden fields;
- why the boundary matters;
- residual leakage.

Paper placement:

- design or security-analysis section, not the main evaluation results.

### Nullifier Conflict Trace

Shows that two same-slot submissions map to the same public nullifier index
without revealing the account slot.

Required fields:

- hidden account label used only in the trace generator;
- public nullifier index;
- first submission status;
- duplicate or replacement status;
- builder-visible candidate count before and after filtering.

Paper placement:

- short table or figure beside shared-nullifier design.

### Mixed Encrypted/Plaintext-Compatible Nullifier Trace

Shows that an encrypted candidate and a plaintext-compatible path can converge
on the same confirmed-nullifier view inside a closed GhostPool admission domain.

Required fields:

- encrypted candidate nullifier;
- plaintext-compatible artifact nullifier;
- certificate or artifact type;
- filtering result;
- limitation label stating that arbitrary plaintext Ethereum bypass does not
  satisfy the GhostPool nullifier invariant.

Paper placement:

- short table in design/evaluation bridge, or appendix if space is tight.

### Retention And Reorg Sanity Trace

Shows that confirmed nullifiers are retained over the freshness horizon, pruned,
and rolled back on reorg.

Required fields:

- horizon;
- batch size;
- reorg depth;
- retained count before and after;
- candidate revalidation result.

Paper placement:

- small table, appendix if the main evaluation is already full.

### Integration Boundary Table

Shows exactly what each environment supports.

Required rows:

- local synthetic;
- recorded replay;
- Reth/devnet prepare;
- Reth/devnet live submit, only if real evidence exists.

Required columns:

- chain data source;
- witness source;
- proof kind;
- submission path;
- confirmed-nullifier source;
- what claims this environment can and cannot support.

Paper placement:

- implementation section, or appendix if the real integration result is weak.

## Optional Or Appendix-Only Measurements

These are useful, but they should not block the core paper unless the authors
choose to broaden the evaluation.

- detailed calibration-model comparisons;
- artifact/full-trace I/O overhead;
- replacement policy microbenchmarks;
- larger invalid-workload matrices;
- host-to-host reproducibility;
- recursive aggregation bandwidth reduction;
- real network propagation;
- full Reth txpool or payload-builder integration;
- future-transaction extension experiments;
- fee/gas privacy extensions;
- account abstraction or EIP-7702 variants;
- zk-native ablations.

## Main-Text Budget

For a security-conference paper, the main evaluation should fit in roughly
three to four pages. A practical allocation is:

- one figure for proof and verifier cost;
- one figure for admission under load;
- one figure for invalid-workload robustness;
- one bandwidth-overhead table;
- one small nullifier or visibility table;
- one implementation/integration boundary table if space permits.

Full matrices, raw traces, repeated host runs, and detailed ablations belong in
the appendix or artifact repository.

## Minimum Dataset Contract

The simplified harness should emit raw datasets, not paper-claim certificates.
Each full measurement should produce:

```text
run.toml or run.json
manifest.json
metrics.csv
summary.json
figures/ or figure-input CSVs
report.md
```

The manifest should record only operational context needed for interpretation:

- run ID;
- command line;
- git commit and dirty flag;
- host summary;
- started and finished timestamps;
- workload parameters;
- backend/environment;
- proof kind and verifier cost source;
- output paths.

The harness should fail on parse errors, missing inputs, runtime failures,
non-finite metric values, and missing figure columns. It should not decide
whether a result is paper-usable, complete, or sufficient for a claim.

## Next Design Step

The next document should derive a minimal harness architecture from this
measurement scope. The expected shape is:

```text
config -> run plan -> workload -> backend -> runner -> metrics -> dataset -> figures
```

The core abstraction should be the executable run plan. Paper results should be
recipes over reusable components, not dedicated experiment-specific code paths.
