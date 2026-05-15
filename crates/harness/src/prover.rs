//! Prover selection adapters used by harness scenarios.

use std::sync::Arc;

use async_trait::async_trait;
use ghostpool_proof_types::ProofBackendManifest;
use ghostpool_prover::{LeafProver, LeafProvingOutput, LeafProvingRequest, ProverResult};
use ghostpool_prover_backends::insecure::InsecureNativeProver;
use ghostpool_statement::LeafWitness;
use ghostpool_verifier::LeafVerifier;

use crate::HarnessResult;

/// Prover selected by the harness CLI.
#[derive(Clone)]
pub enum HarnessLeafProver {
    /// Native-checking insecure prover for fast local harness runs.
    InsecureNative(InsecureNativeProver),
    /// Real SP1 compressed prover.
    #[cfg(feature = "sp1")]
    Sp1Compressed(ghostpool_prover_backends::sp1::Sp1LeafCpuProver),
}

impl HarnessLeafProver {
    /// Human-readable prover label.
    pub fn label(&self) -> &'static str {
        match self {
            Self::InsecureNative(_) => "insecure-native",
            #[cfg(feature = "sp1")]
            Self::Sp1Compressed(_) => "sp1-compressed",
        }
    }

    /// Build the matching verifier.
    pub fn verifier(&self) -> HarnessResult<Arc<dyn LeafVerifier>> {
        match self {
            Self::InsecureNative(prover) => Ok(Arc::new(prover.verifier()?)),
            #[cfg(feature = "sp1")]
            Self::Sp1Compressed(prover) => Ok(Arc::new(
                ghostpool_verifier_backends::Sp1Verifier::from_manifest(prover.manifest().clone())?,
            )),
        }
    }
}

#[async_trait]
impl LeafProver<LeafWitness> for HarnessLeafProver {
    fn manifest(&self) -> &ProofBackendManifest {
        match self {
            Self::InsecureNative(prover) => prover.manifest(),
            #[cfg(feature = "sp1")]
            Self::Sp1Compressed(prover) => prover.manifest(),
        }
    }

    async fn prove(
        &self,
        request: LeafProvingRequest<LeafWitness>,
    ) -> ProverResult<LeafProvingOutput> {
        match self {
            Self::InsecureNative(prover) => prover.prove(request).await,
            #[cfg(feature = "sp1")]
            Self::Sp1Compressed(prover) => prover.prove(request).await,
        }
    }
}
