# GhostPool Evidence Contract

Date: 2026-05-13

Status: Milestone 1 output. This document defines which implementation claims
are currently supported, which are blocked, and what artifact metadata every
future proof or benchmark result must carry.

The contract is intentionally conservative. A claim is not paper-usable unless
it maps to a concrete test, benchmark, manifest, artifact, or explicit
limitation.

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
| Builder-safe opened-payload handoff API | Implemented and tested | `BuilderReadyPayload` path rechecks opening state, current head, base fee, replacement state, payload commitment, and confirmed nullifier state. | Sidecar API claim. Must label real vs emulated integration later. | Milestone 5 |
| Block-indexed confirmed-nullifier retention | Implemented and tested | `ghostpool-mempool` stores confirmed nullifier artifacts by block identity and supports reorg rollback in mock tests. | Internal lifecycle claim. Not real-chain extraction evidence yet. | Closed in Milestone 3 |
| Reth-backed canonical anchor lookup | Implemented and tested | Reth provider can support public anchor access. | Anchor lookup claim only. Not txpool, builder, or nullifier-event integration. | Milestone 5 |
| Reth confirmed-nullifier extraction | Scaffolded but not evidence | `ChainEvent` carries typed artifacts, but Reth remains anchor-only and does not implement `ChainNotifier`. | Do not claim real-chain shared namespace. | Milestone 5 |
| Shared nullifier namespace across encrypted and plaintext paths | Implemented and tested | Encrypted and plaintext confirmed-nullifier artifacts converge into the same mempool retained set; plaintext adapter verifies signed transaction binding plus DLEQ. | Closed-domain or sidecar-artifact-stream claim. Not live Ethereum extraction. | Closed in Milestone 3 |
| Plaintext DLEQ cryptography | Implemented and tested | `ghostpool-crypto` builds and verifies DLEQ certificates with transcript binding. | Crypto primitive claim. | Closed in Milestone 3 |
| Plaintext DLEQ admission | Implemented and tested | `ghostpool-chain::ethereum::plaintext` verifies signed EIP-1559 transaction plus certificate and emits `ConfirmedNullifierArtifact::PlaintextDleq` behind the `ethereum-plaintext` feature. | Sidecar artifact claim only until live integration exists. | Closed in Milestone 3 |
| Native statement relation | Implemented and tested | `ghostpool-statement` checks the reference relation over private witnesses, derives `payload_commitment` from the signed transaction, and enforces encrypted-envelope binding with production suites fail-closed. | Reference relation claim only. Not a ZK proof claim. | Milestone 2 |
| Native statement negative coverage | Implemented and tested | Focused tests map the high-value `StatementError` branches, with explicit unreachable-by-construction notes. | Reference-relation regression claim only. | Closed in Milestone 2 |
| Manifest-bound verifier boundary | Implemented and tested | `ghostpool-proof-types`, `ghostpool-verifier`, and verifier backends bind protocol hash, manifest hash, mode, public inputs, and the encryption binding suite. | Architecture and safety claim. | Milestone 2 |
| SP1 verifier adapter | Scaffolded but not evidence | Verifier wiring and negative/fail-closed tests exist. No checked-in valid proof artifact. | Do not claim real SP1 proving evidence yet. | Milestone 4 |
| SP1 proof generation | Scaffolded but not evidence | `ghostpool-prover` is only a port crate. No concrete SP1 proving host exists. | Do not cite SP1 proof-generation time. | Milestone 4 |
| RISC Zero verifier adapter | Scaffolded but not evidence | Verifier wiring and negative/fail-closed tests exist. No checked-in valid receipt artifact. | Do not claim real RISC Zero proving evidence yet. | Future backend milestone |
| RISC Zero proof generation | Scaffolded but not evidence | No concrete RISC Zero proving host exists. | Do not cite RISC Zero proof-generation time. | Future backend milestone |
| Client-side exact-block witness workflow | Scaffolded but not evidence | `ghostpool-client` has the long-lived client/config/request/report/provider boundary. Exact-block provider implementations and the preparation pipeline are still incomplete. | Do not claim end-to-end user workflow. | Milestone 4 |
| Remote prover privacy | Scaffolded but not evidence | Manifest/report fields can disclose assumptions. No remote protocol exists. | Label remote proving unsafe unless a later protocol proves otherwise. | Milestone 4 |
| Poseidon2 commitment suite | Research-only | Suite abstraction exists; only Keccak v1 resolves. | Do not claim Poseidon2 support. | Milestone 6 |
| zk-native ablation | Research-only | No separate statement, suite, or artifact exists. | Future ablation only. | Milestone 6 |
| Evaluation harness | Scaffolded but not evidence | No benchmark harness or artifact writer exists. | Do not make performance claims. | Milestone 5 |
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
