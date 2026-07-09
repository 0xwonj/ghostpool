#[cfg(feature = "sp1")]
use std::path::PathBuf;
use std::sync::Arc;

use async_trait::async_trait;
use ghostpool_primitives::DomainBinding;
#[cfg(feature = "sp1")]
use ghostpool_primitives::EncryptionBindingSuiteId;
use ghostpool_proof_types::{ProofBackendKind, ProofBackendManifest, ProofMode};
use ghostpool_prover::{LeafProver, LeafProvingOutput, LeafProvingRequest, ProverError};
#[cfg(feature = "insecure")]
use ghostpool_prover_backends::insecure::InsecureNativeProver;
#[cfg(feature = "sp1")]
use ghostpool_prover_backends::sp1::{Sp1LeafCpuProver, Sp1ProofKind};
use ghostpool_statement::LeafWitness;
use ghostpool_verifier::LeafVerifier;
#[cfg(feature = "sp1")]
use ghostpool_verifier_backends::Sp1Verifier;

use crate::error::{HarnessError, HarnessResult};
#[cfg(feature = "sp1")]
use crate::params;
use crate::plan::RunPlan;

pub struct RuntimeProofStack {
    pub prover: RuntimeProver,
    pub verifier: Arc<dyn LeafVerifier>,
}

#[derive(Clone)]
pub enum RuntimeProver {
    #[cfg(feature = "insecure")]
    InsecureNative(InsecureNativeProver),
    #[cfg(feature = "sp1")]
    Sp1(Sp1LeafCpuProver),
}

impl RuntimeProver {
    pub fn backend_label(&self) -> &'static str {
        backend_label(self.manifest())
    }

    pub fn mode_label(&self) -> &'static str {
        mode_label(self.manifest())
    }

    pub fn manifest_hash_label(&self) -> String {
        self.manifest().manifest_hash().to_string()
    }
}

#[async_trait]
impl LeafProver<LeafWitness> for RuntimeProver {
    fn manifest(&self) -> &ProofBackendManifest {
        match self {
            #[cfg(feature = "insecure")]
            Self::InsecureNative(prover) => prover.manifest(),
            #[cfg(feature = "sp1")]
            Self::Sp1(prover) => prover.manifest(),
        }
    }

    async fn prove(
        &self,
        request: LeafProvingRequest<LeafWitness>,
    ) -> Result<LeafProvingOutput, ProverError> {
        match self {
            #[cfg(feature = "insecure")]
            Self::InsecureNative(prover) => prover.prove(request).await,
            #[cfg(feature = "sp1")]
            Self::Sp1(prover) => prover.prove(request).await,
        }
    }
}

pub async fn build(run: &RunPlan, domain: &DomainBinding) -> HarnessResult<RuntimeProofStack> {
    match run.proof.kind.as_str() {
        "insecure-native" => build_insecure_native(run, domain),
        "sp1-compressed" => build_sp1(run, domain, "compressed").await,
        "sp1-groth16" => build_sp1(run, domain, "groth16").await,
        other => Err(HarnessError::UnsupportedRun(format!(
            "{} uses unsupported proof kind `{other}` for admission-runtime",
            run.run_id
        ))),
    }
}

#[cfg(feature = "insecure")]
fn build_insecure_native(
    run: &RunPlan,
    domain: &DomainBinding,
) -> HarnessResult<RuntimeProofStack> {
    let prover = InsecureNativeProver::for_domain(domain).map_err(|error| {
        HarnessError::Runtime(format!(
            "{} failed to create insecure native prover: {error}",
            run.run_id
        ))
    })?;
    let verifier = prover.verifier().map_err(|error| {
        HarnessError::Runtime(format!(
            "{} failed to create matching insecure verifier: {error}",
            run.run_id
        ))
    })?;
    Ok(RuntimeProofStack {
        prover: RuntimeProver::InsecureNative(prover),
        verifier: Arc::new(verifier),
    })
}

#[cfg(not(feature = "insecure"))]
fn build_insecure_native(
    run: &RunPlan,
    _domain: &DomainBinding,
) -> HarnessResult<RuntimeProofStack> {
    Err(HarnessError::UnsupportedRun(format!(
        "{} requires ghostpool-harness feature `insecure` for proof kind `insecure-native`",
        run.run_id
    )))
}

#[cfg(feature = "sp1")]
async fn build_sp1(
    run: &RunPlan,
    domain: &DomainBinding,
    kind: &str,
) -> HarnessResult<RuntimeProofStack> {
    let proof_kind = match kind {
        "compressed" => Sp1ProofKind::Compressed,
        "groth16" => Sp1ProofKind::Groth16,
        other => {
            return Err(HarnessError::UnsupportedRun(format!(
                "{} uses unsupported SP1 proof kind `{other}`",
                run.run_id
            )));
        }
    };
    let elf_path = sp1_elf_path(run)?;
    let elf = std::fs::read(&elf_path).map_err(|source| HarnessError::Io {
        path: elf_path.clone(),
        source,
    })?;
    let prover = Sp1LeafCpuProver::setup(
        proof_kind,
        elf,
        domain.fork_ruleset_id.clone(),
        domain.admission_domain_id,
        EncryptionBindingSuiteId::secp256k1_ecies_chacha20poly1305_sha256_v1(),
    )
    .await
    .map_err(|error| {
        HarnessError::Runtime(format!(
            "{} failed to initialize SP1 {kind} prover from {}: {error}",
            run.run_id,
            elf_path.display()
        ))
    })?;
    let verifier = Sp1Verifier::from_manifest(prover.manifest().clone()).map_err(|error| {
        HarnessError::Runtime(format!(
            "{} failed to create matching SP1 verifier: {error}",
            run.run_id
        ))
    })?;
    Ok(RuntimeProofStack {
        prover: RuntimeProver::Sp1(prover),
        verifier: Arc::new(verifier),
    })
}

#[cfg(not(feature = "sp1"))]
async fn build_sp1(
    run: &RunPlan,
    _domain: &DomainBinding,
    kind: &str,
) -> HarnessResult<RuntimeProofStack> {
    Err(HarnessError::UnsupportedRun(format!(
        "{} requires ghostpool-harness feature `sp1` for proof kind `sp1-{kind}`",
        run.run_id
    )))
}

#[cfg(feature = "sp1")]
fn sp1_elf_path(run: &RunPlan) -> HarnessResult<PathBuf> {
    if let Some(path) = params::optional_string(&run.proof.params, "elf")? {
        return Ok(PathBuf::from(path));
    }
    if let Some(path) = std::env::var_os("GHOSTPOOL_SP1_LEAF_ELF") {
        return Ok(PathBuf::from(path));
    }
    Ok(PathBuf::from("target/sp1/ghostpool-sp1-leaf"))
}

pub fn backend_label(manifest: &ProofBackendManifest) -> &'static str {
    match &manifest.backend_kind {
        ProofBackendKind::Fixture => "fixture",
        ProofBackendKind::Native => "native",
        ProofBackendKind::Sp1 => "sp1",
        ProofBackendKind::Risc0 => "risc0",
        ProofBackendKind::Custom(_) => "custom",
        _ => "unknown",
    }
}

pub fn mode_label(manifest: &ProofBackendManifest) -> &'static str {
    match &manifest.proof_mode {
        ProofMode::Fixture => "fixture",
        ProofMode::NativeReference => "native-reference",
        ProofMode::Sp1Core => "sp1-core",
        ProofMode::Sp1Compressed => "sp1-compressed",
        ProofMode::Sp1Groth16 => "sp1-groth16",
        ProofMode::Sp1Plonk => "sp1-plonk",
        ProofMode::Risc0Composite => "risc0-composite",
        ProofMode::Risc0Succinct => "risc0-succinct",
        ProofMode::Risc0Groth16 => "risc0-groth16",
        ProofMode::Risc0DevFake => "risc0-dev-fake",
        ProofMode::Custom(_) => "custom",
        _ => "unknown",
    }
}
