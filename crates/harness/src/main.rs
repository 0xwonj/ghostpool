//! GhostPool harness CLI.

use std::path::PathBuf;
use std::sync::Arc;

use clap::{Parser, ValueEnum};
use ghostpool_harness::{
    EncryptedTxScenario, HarnessBackend, HarnessLeafProver, HarnessManifest, HarnessRunConfig,
    HarnessRunDescriptor, HarnessRuntime, HarnessSummary, LifecycleRecorder, LocalEnv, Scenario,
    Workload, WorkloadKind, write_artifact_bundle,
};
use ghostpool_prover::LeafProver;
use ghostpool_prover_backends::insecure::InsecureNativeProver;

/// Prepare GhostPool harness runs and artifact directories.
#[derive(Debug, Parser)]
#[command(author, version, about)]
struct Args {
    /// Scenario to run.
    #[arg(long, value_enum, default_value_t = ScenarioArg::EncryptedTx)]
    scenario: ScenarioArg,

    /// Workload to use.
    #[arg(long, value_enum, default_value_t = WorkloadArg::SingleTx)]
    workload: WorkloadArg,

    /// Chain backend to use.
    #[arg(long, value_enum, default_value_t = BackendArg::LocalSynthetic)]
    backend: BackendArg,

    /// Event source label. Defaults from --backend.
    #[arg(long)]
    event_source: Option<String>,

    /// Transaction source label.
    #[arg(long, default_value = "generated")]
    tx_source: String,

    /// Opening source label.
    #[arg(long, default_value = "local-ecies-recipient-secret")]
    opening_source: String,

    /// Output directory for the artifact bundle.
    #[arg(long, default_value = "target/harness/encrypted-tx-local")]
    out: PathBuf,

    /// EVM chain ID used by the domain and generated transaction.
    #[arg(long, default_value_t = 31337)]
    chain_id: u64,

    /// User set. Currently supports generated:N.
    #[arg(long, default_value = "generated:1")]
    users: String,

    /// Prover mode.
    #[arg(long, value_enum, default_value_t = ProverArg::InsecureNative)]
    prover: ProverArg,

    /// SP1 leaf ELF path used when --prover sp1-compressed is selected.
    #[cfg(feature = "sp1")]
    #[arg(long, env = "GHOSTPOOL_SP1_LEAF_ELF")]
    sp1_elf: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ScenarioArg {
    /// Encrypted transaction client/admission path.
    EncryptedTx,
}

impl ScenarioArg {
    const fn as_str(self) -> &'static str {
        match self {
            Self::EncryptedTx => "encrypted-tx",
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum WorkloadArg {
    /// One transaction.
    SingleTx,
    /// Batch of transactions.
    BatchN,
}

impl WorkloadArg {
    fn workload(self, user_count: usize) -> Workload {
        match self {
            Self::SingleTx => Workload::single_tx(),
            Self::BatchN => Workload {
                kind: WorkloadKind::BatchN,
                tx_count: user_count,
            },
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum BackendArg {
    /// Synthetic in-process chain and witness backend.
    #[value(name = "local-synthetic", alias = "local")]
    LocalSynthetic,
    /// Recorded replay backend.
    Recorded,
    /// JSON-RPC exact-block anchor and witness backend.
    #[cfg(feature = "json-rpc")]
    JsonRpc,
    /// Reth backend plan.
    Reth,
}

impl BackendArg {
    const fn as_str(self) -> &'static str {
        match self {
            Self::LocalSynthetic => "local-synthetic",
            Self::Recorded => "recorded",
            #[cfg(feature = "json-rpc")]
            Self::JsonRpc => "json-rpc",
            Self::Reth => "reth",
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ProverArg {
    /// Native-checking insecure prover for local harness runs.
    #[value(name = "insecure-native")]
    InsecureNative,
    /// Real SP1 compressed prover, available only in sp1 builds with a guest ELF.
    #[cfg(feature = "sp1")]
    #[value(name = "sp1-compressed")]
    Sp1Compressed,
}

impl ProverArg {
    const fn as_str(self) -> &'static str {
        match self {
            Self::InsecureNative => "insecure-native",
            #[cfg(feature = "sp1")]
            Self::Sp1Compressed => "sp1-compressed",
        }
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    if !matches!(args.backend, BackendArg::LocalSynthetic) {
        return Err(format!(
            "{} backend cannot execute the encrypted-tx lifecycle yet; recorded, json-rpc, and reth modes fail fast until they provide chain events, exact witnesses, transactions, openings, and confirmed-nullifier sources",
            args.backend.as_str()
        )
        .into());
    }

    let user_count = parse_generated_users(&args.users)?;
    let domain = ghostpool_primitives::DomainBinding::new(args.chain_id);
    let workload = args.workload.workload(user_count);
    let prover = build_prover(
        args.prover,
        &domain,
        #[cfg(feature = "sp1")]
        args.sp1_elf.as_ref(),
    )
    .await?;

    let (_users, reports, run, records) = match args.backend {
        BackendArg::LocalSynthetic => {
            let env = LocalEnv::with_generated_users(domain.clone(), user_count)?;
            let users = env
                .users
                .iter()
                .map(|user| user.manifest("generated-eip1559", "fixed-starting-nonce"))
                .collect::<Vec<_>>();
            let backend: Arc<dyn HarnessBackend> = env.backend.clone();
            let run = run_descriptor(&args, &workload, backend.as_ref(), &prover, users.clone());
            let recorder = LifecycleRecorder::new();
            let mut runtime = HarnessRuntime::new(
                HarnessRunConfig::default(),
                backend,
                prover,
                env.users,
                recorder.clone(),
            )?;
            let mut scenario = match args.scenario {
                ScenarioArg::EncryptedTx => EncryptedTxScenario,
            };
            let report = scenario.run(&mut runtime, workload.clone()).await?;
            let records = recorder.snapshot();
            (users, vec![report], run, records)
        }
        BackendArg::Recorded | BackendArg::Reth => unreachable!("unsupported backends fail fast"),
        #[cfg(feature = "json-rpc")]
        BackendArg::JsonRpc => unreachable!("unsupported backend fails fast"),
    };

    let manifest =
        HarnessManifest::from_descriptor(std::env::args().collect(), run.clone(), &records);
    let successful_runs = reports
        .iter()
        .filter(|report| report.status == "completed")
        .count();
    let summary = HarnessSummary {
        runs: reports.len(),
        successful_runs,
        reports,
    };
    write_artifact_bundle(&args.out, &manifest, &summary, &records)?;
    println!(
        "ghostpool harness run recorded: scenario={}, backend={}, artifacts={}",
        manifest.run.scenario,
        manifest.run.chain_backend,
        args.out.display()
    );
    Ok(())
}

async fn build_prover(
    prover: ProverArg,
    domain: &ghostpool_primitives::DomainBinding,
    #[cfg(feature = "sp1")] sp1_elf: Option<&PathBuf>,
) -> Result<HarnessLeafProver, Box<dyn std::error::Error>> {
    match prover {
        ProverArg::InsecureNative => Ok(HarnessLeafProver::InsecureNative(
            InsecureNativeProver::for_domain(domain)?,
        )),
        #[cfg(feature = "sp1")]
        ProverArg::Sp1Compressed => {
            let path = sp1_elf
                .ok_or("--prover sp1-compressed requires --sp1-elf or GHOSTPOOL_SP1_LEAF_ELF")?;
            let elf = std::fs::read(path).map_err(|err| {
                format!("failed to read SP1 leaf ELF at {}: {err}", path.display())
            })?;
            let prover = ghostpool_prover_backends::sp1::Sp1LeafCpuProver::setup_default_domain(
                ghostpool_prover_backends::sp1::Sp1ProofKind::Compressed,
                elf,
            )
            .await?;
            Ok(HarnessLeafProver::Sp1Compressed(prover))
        }
    }
}

fn run_descriptor(
    args: &Args,
    workload: &Workload,
    backend: &dyn HarnessBackend,
    prover: &HarnessLeafProver,
    users: Vec<ghostpool_harness::HarnessUserManifest>,
) -> HarnessRunDescriptor {
    let domain = backend.domain();
    let manifest = prover.manifest();
    HarnessRunDescriptor {
        scenario: args.scenario.as_str().into(),
        workload: workload.label(),
        chain_backend: backend.label().into(),
        chain_backend_kind: backend.kind(),
        backend_capabilities: backend.capabilities(),
        event_source: args
            .event_source
            .clone()
            .unwrap_or_else(|| default_event_source(args.backend).into()),
        tx_source: args.tx_source.clone(),
        prover: args.prover.as_str().into(),
        opening_source: args.opening_source.clone(),
        confirmation_source: backend.confirmation_label().into(),
        chain_id: domain.chain_id,
        protocol_version: domain.version,
        admission_domain_id: domain.admission_domain_id,
        proof_manifest_hash: manifest.manifest_hash(),
        proof_backend_kind: manifest.backend_kind.clone(),
        proof_mode: manifest.proof_mode.clone(),
        commitment_suite_id: manifest.commitment_suite_id.clone(),
        nullifier_h2c_suite_id: manifest.nullifier_h2c_suite_id.clone(),
        encryption_binding_suite_id: manifest.encryption_binding_suite_id.clone(),
        users,
    }
}

fn default_event_source(backend: BackendArg) -> &'static str {
    match backend {
        BackendArg::LocalSynthetic => "local-synthetic",
        BackendArg::Recorded => "replay-jsonl",
        #[cfg(feature = "json-rpc")]
        BackendArg::JsonRpc => "json-rpc-live",
        BackendArg::Reth => "reth-live",
    }
}

fn parse_generated_users(value: &str) -> Result<usize, Box<dyn std::error::Error>> {
    let Some(raw_count) = value.strip_prefix("generated:") else {
        return Err("only --users generated:N is supported by this CLI".into());
    };
    let count = raw_count.parse::<usize>()?;
    if count == 0 {
        return Err("--users generated:N requires N > 0".into());
    }
    Ok(count)
}
