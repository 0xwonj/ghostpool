# ghostpool-proof

Leaf proof verification boundary for the base GhostPool protocol.

The active crate exposes one verifier trait:

```rust
#[async_trait::async_trait]
pub trait LeafVerifier {
    async fn verify(&self, proof: &LeafProof, inputs: &LeafPublicInputs) -> VerifyResult<()>;
}
```

`StubBackend` is a deterministic test backend used by mempool and validator
fixtures. It is not a cryptographic proof system.

Dependency proofs, tick artifacts, recursive aggregation, and the old Plonky3
prototype are archived under `archive/code/pre-v0.2-reset/`.
