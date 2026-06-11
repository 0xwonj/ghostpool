# Protocol Correctness Closure

Date: 2026-05-13

Status: Milestone 2 closure record.

This record closes the immediate correctness and reporting gaps that should not
be carried into nullifier-namespace, client, prover, or benchmark work.

## Scope

This closure covers:

- post-proof admission freshness;
- admission rejection classification and RPC reporting;
- native statement negative coverage;
- production/dev boundary checks that can be enforced before adding more
  surface area.

It does not implement the shared plaintext/encrypted nullifier namespace, real
Reth nullifier artifact extraction, real prover adapters, Poseidon2, or
zk-native ablation work. Those remain future milestones in
[`forward-implementation-plan.md`](./forward-implementation-plan.md).

## Admission And Pool Lifecycle

The pool now performs a final anchor freshness and public anchor-field recheck
after proof verification and before inserting the envelope into the verified
pool.

The insertion path is:

```text
cheap admission checks
-> current confirmed-nullifier check
-> anchor freshness and anchor-field check
-> proof verification
-> final anchor freshness and anchor-field recheck
-> final confirmed-nullifier check
-> verified-pool insert or replacement
```

The final freshness recheck returns the `current_height` used for that check,
and the verified-pool lifecycle stamp records that same height. This avoids
recording a head height that was not actually checked by the final post-proof
freshness guard.

Covered regression:

- an envelope that was fresh before proof verification is rejected at final
  insertion if the chain head moves beyond the configured anchor window before
  insertion.

The pool already retained the final confirmed-nullifier guard:

- an envelope is rejected with `PostProofNullifierUsed` if its nullifier becomes
  confirmed after proof verification and before insertion.

## Rejection Surface

`ghostpool-mempool` now exposes a stable `RejectionCode` enum and
`Error::rejection_code()`.

RPC submission failures now return structured JSON:

```json
{
  "code": "invalid_domain_binding",
  "error": "...",
  "retriable": false,
  "should_drop": true
}
```

This keeps typed library errors as the source of truth while giving clients and
metrics stable machine-readable categories. Human-readable strings remain
diagnostic only.

Retry and drop policy remains intentionally conservative:

- retriable: pool capacity pressure and chain-provider failures;
- permanent drop: invalid proofs, used/nullified state, stale anchors, malformed
  public envelope commitments, domain/version mismatch, and public fee/anchor
  policy failures;
- other lifecycle and policy errors keep explicit codes for clients to decide
  higher-level behavior.

## Native Statement Negative Coverage

The native checker now has focused negative coverage for the high-value
statement branches:

| Error branch | Coverage status |
| --- | --- |
| `LimitExceeded` | covered by signed transaction size limit |
| `NonEip1559Transaction` | covered |
| `InvalidTransactionEncoding` | covered |
| `NonCanonicalTransactionEncoding` | round-trip guard; no current fixture path because Alloy rejects malformed encodings during decode |
| `TrailingTransactionBytes` | covered |
| `ContractCreationUnsupported` | covered |
| `ChainIdMismatch` | covered |
| `ProtocolBindingMismatch` | covered |
| `InvalidSignatureScalar` | covered |
| `HighSSignature` | covered |
| `SignatureRecoveryFailed` | covered |
| `SenderAddressMismatch` | covered |
| `AnchorHeaderHashMismatch` | covered |
| `AnchorHeaderRlpInvalid` | covered (non-header bytes and trailing bytes) |
| `AnchorBlockNumberMismatch` | covered |
| `AnchorStateRootMismatch` | covered |
| `AnchorBaseFeeMissing` | covered |
| `AnchorBaseFeeMismatch` | covered |
| `AccountProofInvalid` | covered |
| `AccountRlpInvalid` | covered |
| `NonceMismatch` | covered |
| `NonceLimitExceeded` | covered |
| `SenderHasCode` | covered |
| `IntrinsicGasTooLow` | covered |
| `FeeCapBelowTipCap` | covered |
| `FeeCapBelowBaseFee` | covered |
| `CostOverflow` | covered |
| `InsufficientBalance` | covered |
| `PublicMetadataMismatch` | covered |
| `PayloadCommitmentMismatch` | covered |
| `PublicMetaCommitmentMismatch` | covered |
| `TxCommitMismatch` | covered |
| `NullifierMismatch` | covered |
| `Crypto` | covered by unsupported nullifier H2C suite |
| `Commitment` | covered by unsupported commitment suite |

This matrix is deliberately tied to `StatementError`, not just happy-path
statement behavior. Future statement variants should update this file and add a
focused test or an explicit unreachable-by-construction note.

## Boundary Decisions

The validator/mempool side remains public-anchor-only. It rechecks canonical
public anchors, public base-fee data, and public block height; it does not fetch
private account witnesses or handle signing scalars.

Fixture and native-reference proof paths remain test/dev evidence only. They are
useful for relation and verifier-port tests, but they are not paper evidence for
real ZK proving.

The archived/historical Rust policy is unchanged in code during this closure:
active crates and docs identify the current architecture, while historical
design records remain documentation. Before paper artifact hardening, any stale
active-looking Rust outside the workspace should either be moved out of normal
search/build scope or explicitly marked historical.

## Verification

Commands run:

```bash
cargo fmt --check
cargo test -p ghostpool-mempool -p ghostpool-validator -p ghostpool-statement --all-targets
cargo test -p ghostpool-validator --test e2e_rpc
cargo check --workspace --all-targets
cargo clippy -p ghostpool-mempool -p ghostpool-validator -p ghostpool-statement --all-targets -- -D warnings
git diff --check
```

The touched-package test command includes the validator `e2e_rpc` target, which
requires loopback listener binding. A sandboxed run failed at listener creation;
the full command and the exact `e2e_rpc` target were run with elevated local
socket permission and passed.
