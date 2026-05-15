# Milestone 5: Production-Like Harness Closure

Date: 2026-05-14

Status: closed for the local synthetic harness scope. This
milestone does not claim direct Reth txpool insertion, direct payload-builder
integration, live Reth confirmed-nullifier extraction, or production-admission
ZK proof generation.

## Scope Decision

Milestone 5 is a harness milestone, not a micro-benchmark crate. The active
artifact path is `ghostpool-harness`, which runs the same scenario shape that a
real provider-backed deployment should use:

```text
chain backend
  -> exact anchor
  -> signed EIP-1559 transaction source
  -> ghostpool-client prepare_encrypted_transaction
  -> prover boundary
  -> GhostPool mempool admission
  -> opening transcript
  -> builder_ready_payloads
  -> confirmed-nullifier application
```

The local backend is synthetic and in-process, but it follows Ethereum account
trie proof rules. The runner no longer
constructs `TxEnvelope` values by hand. The envelope comes from the user-side
client preparation path.

## Crate Boundary

`crates/harness` is the artifact/runtime crate. It assembles components; it
does not own chain data fetching, account proof generation, transaction signing
mechanics, or prover implementations. There is no separate `eval` crate.

Ownership is split as follows:

- `ghostpool-chain`: chain anchors, local-synthetic Ethereum account trie
  construction, JSON-RPC block/proof calls, and future Reth account proofs;
- `ghostpool-client`: user-side preparation, transaction signing helpers,
  signer witness providers, and chain-to-client witness adapters;
- `ghostpool-prover-backends`: `InsecureNativeProver`, SP1 compressed, and
  future prover modes;
- `ghostpool-harness`: scenario/workload/runtime assembly and artifact writing.

The harness owns:

- `HarnessBackend`: swaps local-synthetic, JSON-RPC, recorded, or Reth-style providers;
- `SignedTransactionSource`: swaps generated, static, or replayed signed txs;
- scenario runtime: executes the reusable scenario;
- artifact writing for `manifest.json`, `summary.json`, `steps.jsonl`, and
  `claims.json`.

## Current Backend

The implemented backend is `local-synthetic`.

It provides:

- deterministic block/header data through `ChainAnchorProvider`;
- exact-block account proof witness data through the client
  `PrivateWitnessProvider` boundary;
- generated signed EIP-1559 transaction bytes;
- production secp256k1-ECIES/ChaCha20-Poly1305 encryption binding;
- insecure-native proof for fast local closure;
- synthetic confirmed-nullifier artifacts to exercise the mempool filtering
  path.

This is production-shaped control flow, not production chain data.

## Command

```bash
bash scripts/harness_local.sh
```

Direct equivalent:

```bash
cargo run -p ghostpool-harness -- \
  --backend local-synthetic \
  --scenario encrypted-tx \
  --workload single-tx \
  --prover insecure-native \
  --out target/harness/local-synthetic
```

## Fresh Evidence

Generated on the current host:

```text
target/harness/local-synthetic/
```

Result:

- 1 local synthetic harness run completed;
- chain backend: `local-synthetic`;
- transaction source: `generated-eip1559-local`;
- prover: `insecure-native`;
- integration label: `local-synthetic`;
- confirmation label: `local-synthetic`;
- builder-ready payload count before confirmation: 1;
- confirmed-nullifier filtering removed the payload: true.

## Paper Claim Boundary

Allowed after this milestone:

- local synthetic harness execution claim;
- client prepare -> proof -> mempool -> opening -> handoff control-flow claim;
- builder-safe handoff claim under the local harness label;
- confirmed-nullifier filtering claim under the synthetic confirmation label.

Still not allowed:

- direct Reth txpool or payload-builder integration claims;
- live Reth confirmed-nullifier extraction claims;
- production-admission ZK proof claims from `insecure-native`;
- treating local synthetic chain data as real-chain performance;
- benchmark claims without the generated artifact metadata.

## Verification

```bash
cargo check -p ghostpool-harness
cargo test -p ghostpool-harness
cargo run -p ghostpool-harness -- --backend local-synthetic --out target/harness/local-synthetic
```
