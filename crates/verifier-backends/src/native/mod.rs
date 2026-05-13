//! Native reference verifier backend.
//!
//! This backend executes the Phase 3 statement checker directly. It is useful
//! for relation conformance and fixtures, but it is not a zero-knowledge proof
//! system because the proof payload carries private witness material.

mod manifest;
#[cfg(test)]
mod tests;
mod witness_codec;

use std::time::Instant;

use async_trait::async_trait;
use ghostpool_primitives::{LeafProof, LeafPublicInputs};
use ghostpool_proof_types::ProofBackendManifest;
use ghostpool_statement::{
    NativeChecker, NativeStatementChecker, StatementConfig, StatementLimits,
};
use ghostpool_verifier::{LeafVerifier, ProofReport, VerifyError, VerifyResult};

use manifest::native_manifest_from_config;
use witness_codec::decode_native_witness;

pub use witness_codec::{NATIVE_WITNESS_DOMAIN, NATIVE_WITNESS_ENCODING_ID};

/// Native reference verifier.
#[derive(Debug, Clone)]
pub struct NativeReferenceVerifier {
    manifest: ProofBackendManifest,
    checker: NativeChecker,
    limits: StatementLimits,
}

impl NativeReferenceVerifier {
    /// Create a native verifier from a statement config.
    ///
    /// The config's protocol binding is replaced with the manifest-derived
    /// binding before it is given to `NativeChecker`.
    pub fn new(mut config: StatementConfig) -> VerifyResult<Self> {
        let manifest = native_manifest_from_config(&config)?;
        let limits = config.limits;
        config.protocol_binding = manifest.protocol_binding();
        let checker = NativeChecker::new(config);
        Ok(Self {
            manifest,
            checker,
            limits,
        })
    }
}

#[async_trait]
impl LeafVerifier for NativeReferenceVerifier {
    fn manifest(&self) -> &ProofBackendManifest {
        &self.manifest
    }

    async fn verify(
        &self,
        proof: &LeafProof,
        inputs: &LeafPublicInputs,
    ) -> VerifyResult<ProofReport> {
        let started = Instant::now();
        let expected_protocol_hash = self.protocol_hash()?;
        if inputs.protocol_hash != expected_protocol_hash {
            return Err(VerifyError::ProtocolHashMismatch {
                expected: expected_protocol_hash,
                got: inputs.protocol_hash,
            });
        }

        let witness = decode_native_witness(proof.data.as_ref(), self.limits)?;
        self.checker
            .check(&witness, inputs)
            .map_err(|err| VerifyError::GuestRejectedStatement(err.to_string()))?;

        Ok(
            ProofReport::new(self.manifest(), proof, inputs, started.elapsed())?
                .with_warning("native verifier is a non-ZK reference checker"),
        )
    }
}
