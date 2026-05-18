# GhostPool Evidence Contract

Date: 2026-05-13

Status: Milestone 1 output. This document defines which implementation claims
are currently supported, which are blocked, and what artifact metadata every
future proof or benchmark result must carry.

The contract is intentionally conservative. A claim is not paper-usable unless
it maps to a concrete test, benchmark, manifest, artifact, or explicit
limitation.

Paper-facing experiment definitions live in
[`paper-experiment-plan.md`](./paper-experiment-plan.md). That document defines
which experiments should be run, how harness results should be labeled, and
which limitations must appear with each result.

The ideal harness control, measurement, artifact, and claim-audit surface for
those experiments is defined in
[`paper-experiment-harness-design.md`](./paper-experiment-harness-design.md).

## Status Labels

| Status | Meaning |
| --- | --- |
| Implemented and tested | The code path exists and has focused tests. |
| Benchmark-backed | The code path has reproducible benchmark artifacts. |
| Emulated evidence | The measured path exists only through an explicit emulation or fixture. |
| Scaffolded but not evidence | Interfaces or negative tests exist, but positive production evidence is missing. |
| Research-only | The work is useful for analysis but is not the Ethereum-compatible production line. |
| Out of scope | The base protocol and paper should not claim it. |

## Current Evidence Ledger

| Claim or capability | Status | Current evidence | Paper use | Next owner |
| --- | --- | --- | --- | --- |
| Production-shaped encrypted admission pipeline | Implemented and tested | `ghostpool-mempool` admission checks domain, commitments, nullifier state, freshness, and proof reports. Tests are fixture-backed. | Architecture claim only; not ZK performance evidence. | Milestone 2 |
| Builder-visible encrypted inclusion candidate API | Implemented and tested | `ghostpool-mempool` exposes `EncryptedInclusionCandidate` values after anchor, base-fee, replacement, expiry, and confirmed-nullifier revalidation. The default `ghostpool-harness local-stream` path selects only this encrypted surface and does not require opening/decryption. | Local protocol-flow simulation claim only. Not direct Reth txpool or payload-builder integration. Not opened-payload builder handoff. | Closed in local stream slice |
| Block-indexed confirmed-nullifier retention | Implemented and tested | `ghostpool-mempool` stores confirmed nullifier artifacts by block identity and supports reorg rollback in mock tests. | Internal lifecycle claim. Not real-chain extraction evidence yet. | Closed in Milestone 3 |
| Reth-backed canonical anchor lookup | Implemented and tested | Reth provider can support public anchor access. | Anchor lookup claim only. Not txpool, builder, or nullifier-event integration. | Milestone 5 |
| Reth confirmed-nullifier extraction | Scaffolded but not evidence | `ChainEvent` carries typed artifacts, but Reth remains anchor-only and does not expose a `ChainEventSource`. | Do not claim real-chain shared namespace. | Milestone 5 |
| Shared nullifier namespace across encrypted and plaintext paths | Implemented and tested | Encrypted and plaintext confirmed-nullifier artifacts converge into the same mempool retained set; plaintext adapter verifies signed transaction binding plus DLEQ. | Closed-domain or sidecar-artifact-stream claim. Not live Ethereum extraction. | Closed in Milestone 3 |
| Plaintext DLEQ cryptography | Implemented and tested | `ghostpool-crypto` builds and verifies DLEQ certificates with transcript binding. | Crypto primitive claim. | Closed in Milestone 3 |
| Plaintext DLEQ admission | Implemented and tested | `ghostpool-chain::ethereum::plaintext` verifies signed EIP-1559 transaction plus certificate and emits `ConfirmedNullifierArtifact::PlaintextDleq` behind the `ethereum-plaintext` feature. | Sidecar artifact claim only until live integration exists. | Closed in Milestone 3 |
| Native statement relation | Implemented and tested | `ghostpool-statement` checks the reference relation over private witnesses, derives `payload_commitment` from the signed transaction, and enforces the production secp256k1-ECIES/ChaCha20-Poly1305 encrypted-envelope binding with unsupported suites fail-closed. | Reference relation claim only. Not a ZK proof claim. | Milestone 2 |
| Native statement negative coverage | Implemented and tested | Focused tests map the high-value `StatementError` branches, with explicit unreachable-by-construction notes. | Reference-relation regression claim only. | Closed in Milestone 2 |
| Manifest-bound verifier boundary | Implemented and tested | `ghostpool-proof-types`, `ghostpool-verifier`, and verifier backends bind protocol hash, manifest hash, mode, public inputs, and the encryption binding suite. | Architecture and safety claim. | Milestone 2 |
| SP1 verifier adapter | Implemented and tested | `ghostpool-verifier-backends` verifies bounded SP1 proof envelopes, checks the GhostPool public-values journal before SDK verification, binds the SP1 program vkey hash, circuit verifier-key hash, and circuit/proof artifact version `v6.1.0`, and accepts a valid compressed SP1 production-fixture proof through the real SP1 verifier. Groth16/PLONK verifier wiring remains available, but no PLONK artifact is required for Milestone 4. | Real SP1 verifier-boundary and compressed proof verification claim only. Do not use compressed mode as ZK or production-admission evidence. | Closed in Milestone 4 |
| SP1 compressed proof generation | Implemented and tested | `ghostpool-prover-backends` has a local SP1 CPU prover host; the SP1 guest ELF builds with `cargo prove build --locked -p ghostpool-sp1-leaf-guest --elf-name ghostpool-sp1-leaf --output-directory target/sp1 --rustflags=-Cjump-tables=no`; the ignored compressed production e2e passed with `cargo test -p ghostpool-prover-backends --features sp1 --test sp1_production sp1_compressed_proof_verifies_against_production_fixture -- --ignored --nocapture` and verified a real compressed SP1 proof in 173.94s on the current host. | Real SP1 zkVM integration evidence only. Do not claim zero-knowledge privacy, production admission, or benchmark-backed performance from this compressed proof. | Closed in Milestone 4 |
| Admission-eligible ZK proof generation | Research-only | PLONK/GNARK wrapping is intentionally not a Milestone 4 blocker. The expected production path is a later custom-circuit/Plonky3-style backend or another admission-grade ZK proof system. | Do not claim production-admission ZK proof completion yet. | Future custom-circuit milestone |
| RISC Zero verifier adapter | Scaffolded but not evidence | Verifier wiring and negative/fail-closed tests exist. No checked-in valid receipt artifact. | Do not claim real RISC Zero proving evidence yet. | Future backend milestone |
| RISC Zero proof generation | Scaffolded but not evidence | No concrete RISC Zero proving host exists. | Do not cite RISC Zero proof-generation time. | Future backend milestone |
| Client-side exact-block witness workflow | Implemented and tested | `ghostpool-client` has the long-lived client/config/request/report/provider boundary, exact-block witness-provider validation, JSON-RPC EIP-1898 request construction, signer boundary, production encryption adapter, and native-checking preparation tests. | User-side preparation architecture claim. The compressed SP1 fixture is real SP1 integration evidence, not final production-admission ZK evidence. | Closed in Milestone 4 |
| Remote prover privacy | Implemented and tested | Milestone 4 production config is local-prover only; client preparation rejects remote witness disclosure for this path and reports local witness handling. | Local-prover privacy claim only. Remote proving remains unsafe/out of scope. | Milestone 4 |
| Poseidon2 commitment suite | Research-only | Suite abstraction exists; only Keccak v1 resolves. | Do not claim Poseidon2 support. | Milestone 6 |
| zk-native ablation | Research-only | No separate statement, suite, or artifact exists. | Future ablation only. | Milestone 6 |
| Local synthetic stream harness | Implemented and tested | `ghostpool-harness` writes `manifest.json`, `summary.json`, privacy-classed JSONL stream artifacts, and `claims.json`. Local stream runs use the real client preparation path, exact-anchor account witnesses, fixture-native proof boundary, mempool admission, encrypted candidate selection, nonce-only synthetic projection, and canonical confirmed-nullifier filtering. | Paper harness claims may cite only backend labels and claim boundaries present in the artifact bundle. Fixture-native proof is not ZK or production-admission evidence. Local synthetic chain data is not real-chain performance evidence. | Closed in local stream slice |
| Ethereum compatibility tax measurement | Research-only | Hash/crypto boundaries allow measurement design; no benchmarks exist. | Future ablation/evaluation claim only. | Milestone 6 |
| Private future transactions | Out of scope | Explicit non-goal in the protocol spec. | Do not claim. | None |
| Fee/gas privacy | Out of scope | Public metadata is deliberately visible. | Do not claim. | None |
| Network-origin privacy | Out of scope | Explicit non-goal. | Do not claim. | None |
| Builder privacy or MEV prevention | Out of scope | Explicit non-goal. | Do not claim. | None |
| Account abstraction or EIP-7702 support | Out of scope | Explicit non-goal. | Do not claim. | None |

## Required Artifact Metadata

Every proof, benchmark, or paper-evaluation artifact must record:

- code revision;
- dirty-worktree status;
- command line;
- feature flags;
- crate/package and target;
- backend manifest hash;
- proof mode;
- proof backend kind;
- commitment suite ID;
- nullifier H2C suite ID;
- encryption binding suite ID;
- admission domain ID;
- chain ID;
- protocol version;
- fork ruleset ID;
- hardware model;
- OS and kernel version;
- Rust toolchain;
- relevant SDK versions;
- workload configuration;
- random seed where applicable;
- real vs emulated integration label;
- local vs remote prover profile;
- witness-disclosure statement.

Benchmark artifacts must additionally record:

- warmup policy;
- sample count;
- concurrency level;
- input sizes;
- pool size;
- reorg horizon;
- freshness window;
- proof sizes;
- failure/rejection class distribution.

Proof artifacts must additionally record:

- proof envelope serialization ID;
- manifest file path or embedded manifest hash;
- public input hash;
- journal schema hash where applicable;
- guest image ID or verifying key hash;
- prover report;
- verifier report.

## Do Not Cite As Paper Evidence

The following are useful implementation or regression tools, but they are not
paper evidence for the corresponding production claims:

- fixture proofs;
- `InsecureFixtureVerifier`;
- native reference checking as zero-knowledge evidence;
- invalid-proof rejection tests as positive zkVM evidence;
- SP1/RISC Zero fail-closed skeleton behavior as real proving;
- Reth anchor lookup as txpool or builder integration;
- mock chain events as real confirmed-nullifier ingestion;
- emulated handoff as live Reth integration;
- zk-native ablation numbers as Ethereum-compatible performance;
- remote proving paths that receive private witnesses or signing scalars as
  privacy-preserving user flows.

## Claim Admission Rule

A paper-facing claim may be promoted only when it has one of:

- a focused test path;
- a reproducible benchmark artifact;
- a manifest-bound proof artifact;
- a documented emulation label;
- or an explicit limitation entry.

Claims without one of these remain scaffolded, research-only, or out of scope.
