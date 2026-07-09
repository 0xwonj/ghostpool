# GhostPool ZK Privacy Requirements

Date: 2026-05-19

Status: privacy requirements artifact for the Plonky3 prover backend master
plan. This document owns the privacy claim, allowed leakage, forbidden leakage,
ZK gates, and report/error privacy. It does not own concrete hash, commitment,
or nullifier primitive selection.

Primary inputs:

- [`plonky3-prover-backend-master-plan.md`](./plonky3-prover-backend-master-plan.md)
- [`protocol-spec.md`](../protocol-spec.md)
- [`ghostpool-leaf-proof-spec.md`](./ghostpool-leaf-proof-spec.md)
- [`plonky3-stark-zk-theory-notes.md`](./plonky3-stark-zk-theory-notes.md)
- [`plonky3-critical-review-notes.md`](./plonky3-critical-review-notes.md)

External references:

- [Goldwasser, Micali, Rackoff zero knowledge](https://epubs.siam.org/doi/10.1137/0218012)
- [STARK paper](https://starkware.co/wp-content/uploads/2022/05/STARK-paper.pdf)
- [A note on adding zero-knowledge to STARKs](https://eprint.iacr.org/2024/1037.pdf)
- [Random Oracle Methodology, Revisited](https://arxiv.org/abs/cs/0010019)

## Privacy Claim Boundary

GhostPool's active protocol claim is narrow:

```text
Admission validators should not learn sender or nonce during encrypted
admission, while still checking enough public and proven private facts to reject
invalid leaves, duplicate nullifiers, stale anchors, and under-resourced
head-of-line transactions.
```

This does not claim fee/gas privacy, ciphertext-length privacy, network-origin
privacy, post-decryption privacy, or builder privacy.

## Formal Target

Let:

- `x` be the public instance: the versioned public inputs, backend manifest
  identity, proof serialization identity, and all validator-observable public
  envelope metadata;
- `w` be the private witness for the leaf relation;
- `pi` be the serialized proof and every verifier-observable proof artifact;
- `L(x)` be the allowed-leakage function.

The target statement is:

```text
For every accepted public instance x with some witness w such that R(x, w),
there exists a simulator S that, given only x and L(x), produces a proof-view
distribution indistinguishable from the real prover/verifier view.
```

The proof view includes:

- serialized proof bytes;
- all commitment roots;
- opened values;
- Merkle authentication paths and salts;
- FRI layers, query openings, DEEP openings, and final polynomial data;
- Fiat-Shamir challenges and proof-of-work counters;
- proof size and shape;
- verifier reports, warnings, error classes, and timing classes if observable.

For a Plonky3 STARK backend, the likely deployable claim is:

```text
Computational non-interactive zero knowledge in the random-oracle model, with
an explicit statistical hiding margin for FRI/opening leakage, assuming a
pinned hiding PCS/MMCS configuration, fresh CSPRNG randomness, collision-
resistant transcript/hash instantiations, and local-only real-witness proving.
```

GhostPool should not claim perfect zero knowledge for the deployed system unless
the proof covers the full deployed object: polynomial protocol, commitments,
Fiat-Shamir transform, serialization, implementation parameters, reports, and
operational side channels.

## Allowed Leakage

| Artifact | Allowed leakage | Notes |
| --- | --- | --- |
| `nullifier` | Same-slot equality within the admission domain. | This is required for replacement and duplicate detection. |
| `payload_commitment` | Commitment value and later equality to opened payload. | It must not reveal payload contents beyond the selected suite's commitment assumptions. |
| `ciphertext_commitment` | Commitment to ciphertext, public encryption header, and context. | Ciphertext length and public transcript fields are public. |
| `public_meta` and commitment | Gas limit, max fee, and max priority fee. | These values are intentionally public policy inputs. |
| `tx_commit` | Binding digest over public leaf fields. | Should not add leakage beyond bound public fields. |
| `anchor` | Public block hash, number, state root, and base fee. | Validator-side public chain data. |
| `chain_id`, `protocol_version`, `protocol_hash` | Public protocol and backend identity. | Backend identity leakage is expected. |
| Verification result | Success/failure under public policy. | Error classes must be privacy-reviewed. |
| Proof size/timing | Allowed only if fixed or explicitly budgeted. | Otherwise this is a side-channel risk. |

Allowed leakage must be computable from `x` and public admission state. If it
depends on sender, nonce, transaction structure, account proof shape, or private
intermediate values, it is not automatically allowed.

## Forbidden Leakage

The proof system, reports, logs, and operational flow must not reveal:

- sender address;
- nonce;
- signing scalar or equivalent nullifier secret;
- recovered public key, unless a future protocol revision makes it public;
- signed transaction bytes, calldata, destination, value, and access-list
  contents;
- account RLP, account balance, code hash, storage root, and MPT path;
- ECIES ephemeral scalar and ECDH shared secret;
- decrypted payload;
- private parser branches, table multiplicities, failing row IDs, or lookup
  traces;
- intermediate Keccak, SHA-256, H2C, ECDSA, MPT, HKDF, ChaCha, or Poly1305
  values not already public by protocol.

## Adversary Model

The privacy review should handle at least:

- an admission validator that sees envelopes, public inputs, proof bytes,
  reports, timing, duplicate/replacement outcomes, and malformed submissions;
- a gossip observer with the same network-visible artifacts but no local
  validator internals;
- a malicious submitter that can choose malformed proofs and envelopes to probe
  verifier behavior;
- repeated submissions with the same or related witnesses;
- stale anchors, proof replay, duplicate nullifiers, and replacement attempts;
- a remote prover, if allowed by a future mode;
- a private witness provider that necessarily sees address-dependent witness
  requests unless it is local or separately privacy-preserving.

Remote proving for real witnesses should be treated as witness disclosure unless
a separate MPC, TEE, threshold, or other remote-private proving model is
specified and reviewed. For admission-grade privacy, the default profile is
local-only proving.

## Relation Leakage Versus Proof-System ZK

These are separate reviews:

- relation-level leakage: what GhostPool intentionally exposes through public
  inputs, commitments, metadata, nullifier equality, and admission behavior;
- proof-system zero knowledge: whether the proof transcript reveals anything
  more than the public relation leakage.

A Plonky3 proof can be zero knowledge while public inputs still intentionally
leak fee, gas, anchor, ciphertext size, or same-nullifier equality. Conversely,
a strong relation-level privacy design can be defeated by a non-hiding or
misconfigured proof transcript.

## STARK-Specific ZK Requirements

For any FRI/STARK backend, the ZK evidence must address:

- masking of witness trace polynomials;
- masking of quotient polynomials and decomposed quotient chunks;
- FRI query leakage and DEEP query leakage;
- extension-field query accounting;
- batching and linear-combination masks;
- lookup, permutation, memory, and grand-product leakage;
- hiding commitments for all witness-dependent oracles;
- Fiat-Shamir transcript order and domain separation;
- fresh randomness, salts, and random-codeword generation;
- fixed or allowed proof shape.

The ePrint note on STARK ZK is directly relevant because it identifies quotient
decomposition, FRI query handling, and permutation arguments as common sources
of privacy mistakes.

## Report and Error Privacy

Validator-facing reports should expose only:

- backend identity;
- public-input hash or commitment to public inputs;
- verification success/failure;
- public security-profile identifiers;
- fixed manifest-derived limits and warnings.

Reports should not expose native `StatementReport` fields such as sender,
transaction hash, signing hash, intrinsic gas derived from private parsing, or
private failure locations unless a future protocol explicitly classifies them
as public.

Malformed-proof handling must be panic-free and allocation-bounded. Verifier
panics are both availability risks and potential side channels.

## Ciphertext Correctness and DoS

Ciphertext correctness is primarily a liveness and DoS question, not the core
sender/nonce privacy claim. The research should compare two modes.

| Mode | Admission proof | Opening check | DoS posture | Cost posture |
| --- | --- | --- | --- | --- |
| Late-opening baseline | Does not prove decryptability; proves valid hidden payload and binds public ciphertext via `ciphertext_commitment`. | Decrypts/authenticates and checks opened payload against `payload_commitment`. | Valid-proof/garbage-ciphertext submissions are possible and must be handled by expiry, rate limits, fees/deposits, invalid-opening state, and builder-safe output. | Removes ECIES/ECDH/HKDF/ChaCha constraints from the STARK relation. |
| Admission-time binding | Proves ciphertext encrypts the same hidden payload. | Still rechecks opening before execution. | Stronger garbage-ciphertext rejection at admission. | Very high cost for the existing ECIES/HKDF/ChaCha suite. |

The baseline should not claim admission-time ciphertext correctness. It may
claim that ciphertext/payload mismatch is detected at opening, provided the pool
does not hand unopened or invalidly opened entries to builder-facing execution
paths.

The stronger mode should remain in the research as a comparison point. It
should be evaluated against the baseline with a cost/security delta rather than
treated as mandatory. A STARK-friendly verifiable encryption suite is plausible
future work, but it requires separate cryptographic design and independent
review before it can support production claims.

## Privacy Review Gates

An admission-grade privacy claim is blocked while any of the following remain
unresolved:

- no simulator-oriented definition for the exact deployed protocol;
- no allowed-leakage function covering proof bytes, reports, timing, and
  replacement behavior;
- non-hiding PCS/MMCS components in any witness-dependent path;
- Plonky3 hiding configuration not pinned in the manifest;
- no salt, RNG, random-codeword, FRI-query, DEEP-query, and quotient
  decomposition budget;
- lookup/permutation arguments over private data without separate leakage
  analysis;
- proof shape varies with forbidden witness information;
- remote proving receives real witness material while still being described as
  sender/nonce private from the prover;
- verifier reports or logs expose private relation data;
- audit evidence is used as a substitute for a GhostPool-specific privacy
  proof.
