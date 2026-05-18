//! GhostPool harness CLI.

use std::path::PathBuf;
use std::sync::Arc;

use clap::{Parser, ValueEnum};
use ghostpool_harness::{
    AnchorPolicy, HarnessBackend, HarnessLeafProver, HarnessManifest, HarnessRunConfig,
    HarnessRunDescriptor, HarnessRuntime, HarnessStreamConfigRecord, HarnessSummary,
    LifecycleRecorder, LocalBaseFeePolicy, LocalBuilderPolicy, LocalEnv, LocalStreamClockMode,
    LocalStreamConfig, LocalStreamScenario, Scenario, Workload, WorkloadKind,
    write_artifact_bundle,
};
use ghostpool_prover::LeafProver;
use ghostpool_prover_backends::insecure::InsecureNativeProver;

/// Prepare GhostPool harness runs and artifact directories.
#[derive(Debug, Parser)]
#[command(author, version, about)]
struct Args {
    /// Scenario to run.
    #[arg(long, value_enum, default_value_t = ScenarioArg::LocalStream)]
    scenario: ScenarioArg,

    /// Chain backend to use.
    #[arg(long, value_enum, default_value_t = BackendArg::LocalSynthetic)]
    backend: BackendArg,

    /// Event source label. Defaults from --backend.
    #[arg(long)]
    event_source: Option<String>,

    /// Transaction source label.
    #[arg(long, default_value = "generated")]
    tx_source: String,

    /// Output directory for the artifact bundle.
    #[arg(long, default_value = "target/harness/local-stream")]
    out: PathBuf,

    /// EVM chain ID used by the domain and generated transaction.
    #[arg(long, default_value_t = 31337)]
    chain_id: u64,

    /// User set. Currently supports generated:N.
    #[arg(long, default_value = "generated:1")]
    users: String,

    /// Number of local synthetic stream blocks.
    #[arg(long, default_value_t = 1)]
    blocks: u64,

    /// Maximum newly scheduled transactions per block.
    #[arg(long, default_value_t = 1)]
    txs_per_block: usize,

    /// Maximum encrypted candidates included per block.
    #[arg(long)]
    builder_capacity: Option<usize>,

    /// Per-user pending reservation cap.
    #[arg(long, default_value_t = 1)]
    max_in_flight_per_user: usize,

    /// Local builder inclusion policy.
    #[arg(long, value_enum, default_value_t = InclusionPolicyArg::Fifo)]
    inclusion_policy: InclusionPolicyArg,

    /// Clock mode.
    #[arg(long, value_enum, default_value_t = ClockArg::Virtual)]
    clock: ClockArg,

    /// Logical block time increment in milliseconds.
    #[arg(long, default_value_t = 12_000)]
    block_time_ms: u64,

    /// Opening policy for the default stream path.
    #[arg(long, value_enum, default_value_t = OpeningPolicyArg::None)]
    opening_policy: OpeningPolicyArg,

    /// Local state projection mode.
    #[arg(long, value_enum, default_value_t = StateProjectionArg::NonceOnly)]
    state_projection: StateProjectionArg,

    /// Anchor confirmation depth.
    #[arg(long, default_value_t = 0)]
    anchor_confirmations: u64,

    /// Base-fee policy.
    #[arg(long, value_enum, default_value_t = BaseFeePolicyArg::Constant)]
    base_fee_policy: BaseFeePolicyArg,

    /// Determinism seed consumed by local stream generation and recorded in artifacts.
    #[arg(long, default_value_t = 0)]
    seed: u64,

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
    /// Local synthetic encrypted-candidate stream.
    #[value(name = "local-stream")]
    LocalStream,
}

impl ScenarioArg {
    const fn as_str(self) -> &'static str {
        match self {
            Self::LocalStream => "local-stream",
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum BackendArg {
    /// Synthetic in-process chain and witness backend.
    #[value(name = "local-synthetic")]
    LocalSynthetic,
    /// Recorded replay backend.
    Recorded,
    /// JSON-RPC exact-block anchor and witness backend.
    #[cfg(feature = "json-rpc")]
    JsonRpc,
    /// Reth backend plan.
    Reth,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum InclusionPolicyArg {
    /// Deterministic candidate sequence order.
    Fifo,
    /// Public max-fee, then priority-fee, descending.
    FeeDesc,
    /// Include no candidates.
    None,
}

impl InclusionPolicyArg {
    const fn policy(self) -> LocalBuilderPolicy {
        match self {
            Self::Fifo => LocalBuilderPolicy::Fifo,
            Self::FeeDesc => LocalBuilderPolicy::FeeDesc,
            Self::None => LocalBuilderPolicy::None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum OpeningPolicyArg {
    /// Do not open payloads in the default local stream.
    None,
}

impl OpeningPolicyArg {
    const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum ClockArg {
    /// Deterministic virtual clock.
    Virtual,
    /// Pace synthetic blocks by --block-time-ms.
    Realtime,
}

impl ClockArg {
    const fn clock(self) -> LocalStreamClockMode {
        match self {
            Self::Virtual => LocalStreamClockMode::Virtual,
            Self::Realtime => LocalStreamClockMode::Realtime,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum StateProjectionArg {
    /// Nonce-only synthetic projection.
    NonceOnly,
}

impl StateProjectionArg {
    const fn as_str(self) -> &'static str {
        match self {
            Self::NonceOnly => "nonce-only",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum BaseFeePolicyArg {
    /// Keep base fee constant across local synthetic blocks.
    Constant,
    /// Scheduled base-fee placeholder.
    Schedule,
}

impl BaseFeePolicyArg {
    const fn policy(self) -> LocalBaseFeePolicy {
        match self {
            Self::Constant => LocalBaseFeePolicy::Constant,
            Self::Schedule => LocalBaseFeePolicy::Schedule,
        }
    }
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

#[derive(Debug)]
struct LocalStreamCliSettings {
    config: LocalStreamConfig,
    run_config: HarnessRunConfig,
    workload: Workload,
    manifest_config: HarnessStreamConfigRecord,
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
            "{} backend cannot execute the local stream yet; recorded, json-rpc, and reth modes fail fast until they provide chain events, exact witnesses, transactions, encrypted candidate transport, and confirmed-nullifier sources",
            args.backend.as_str()
        )
        .into());
    }

    let user_count = parse_generated_users(&args.users)?;
    let settings = local_stream_settings(&args, user_count)?;
    let domain = ghostpool_primitives::DomainBinding::new(args.chain_id);
    let prover = build_prover(
        args.prover,
        &domain,
        #[cfg(feature = "sp1")]
        args.sp1_elf.as_ref(),
    )
    .await?;

    let (_users, reports, run, records) = match args.backend {
        BackendArg::LocalSynthetic => {
            let env = LocalEnv::with_generated_users_txs_and_history(
                domain.clone(),
                user_count,
                usize::try_from(settings.config.blocks)
                    .map_err(|_| "--blocks is too large for this platform")?,
                settings.run_config.anchor_policy.confirmations,
            )?;
            let users = env
                .users
                .iter()
                .map(|user| user.manifest("generated-eip1559", "anchor-account-state"))
                .collect::<Vec<_>>();
            let backend: Arc<dyn HarnessBackend> = env.backend.clone();
            let run = run_descriptor(
                &args,
                &settings.workload,
                Some(settings.manifest_config.clone()),
                backend.as_ref(),
                &prover,
                users.clone(),
            );
            let recorder = LifecycleRecorder::new();
            let mut runtime = HarnessRuntime::new(
                settings.run_config,
                backend,
                prover,
                env.users,
                recorder.clone(),
            )?;
            let mut scenario = match args.scenario {
                ScenarioArg::LocalStream => LocalStreamScenario::new(settings.config),
            };
            let report = scenario
                .run(&mut runtime, settings.workload.clone())
                .await?;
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
    stream_config: Option<HarnessStreamConfigRecord>,
    backend: &dyn HarnessBackend,
    prover: &HarnessLeafProver,
    users: Vec<ghostpool_harness::HarnessUserManifest>,
) -> HarnessRunDescriptor {
    let domain = backend.domain();
    let manifest = prover.manifest();
    HarnessRunDescriptor {
        scenario: args.scenario.as_str().into(),
        workload: workload.label(),
        stream_config,
        chain_backend: backend.label().into(),
        chain_backend_kind: backend.kind(),
        backend_capabilities: backend.capabilities(),
        event_source: args
            .event_source
            .clone()
            .unwrap_or_else(|| default_event_source(args.backend).into()),
        tx_source: args.tx_source.clone(),
        prover: args.prover.as_str().into(),
        opening_source: "none".into(),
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

fn local_stream_settings(
    args: &Args,
    user_count: usize,
) -> Result<LocalStreamCliSettings, Box<dyn std::error::Error>> {
    if args.block_time_ms == 0 {
        return Err("--block-time-ms must be positive".into());
    }
    if args.txs_per_block > user_count {
        return Err(
            "--txs-per-block cannot exceed generated user count in the default local stream".into(),
        );
    }
    if args.anchor_confirmations > 100 {
        return Err(
            "--anchor-confirmations exceeds the local synthetic initial history depth".into(),
        );
    }

    let txs_per_block = args.txs_per_block;
    let builder_capacity = args.builder_capacity.unwrap_or(txs_per_block);
    let config = LocalStreamConfig {
        blocks: args.blocks,
        txs_per_block,
        builder_capacity,
        max_in_flight_per_user: args.max_in_flight_per_user,
        inclusion_policy: args.inclusion_policy.policy(),
        clock: args.clock.clock(),
        block_time_ms: args.block_time_ms,
        base_fee_policy: args.base_fee_policy.policy(),
        seed: args.seed,
    };
    config.validate()?;
    let workload = stream_workload(&config)?;
    let manifest_config = stream_config_record(args, &config)?;
    let run_config = HarnessRunConfig {
        anchor_policy: AnchorPolicy {
            confirmations: args.anchor_confirmations,
        },
        ..HarnessRunConfig::default()
    };
    Ok(LocalStreamCliSettings {
        config,
        run_config,
        workload,
        manifest_config,
    })
}

fn stream_workload(config: &LocalStreamConfig) -> Result<Workload, Box<dyn std::error::Error>> {
    let blocks = usize::try_from(config.blocks).map_err(|_| "--blocks is too large")?;
    let tx_count = blocks
        .checked_mul(config.txs_per_block)
        .ok_or("stream workload tx_count overflow")?;
    Ok(Workload {
        kind: WorkloadKind::StreamDuration,
        tx_count,
    })
}

fn stream_config_record(
    args: &Args,
    config: &LocalStreamConfig,
) -> Result<HarnessStreamConfigRecord, Box<dyn std::error::Error>> {
    Ok(HarnessStreamConfigRecord {
        blocks: config.blocks,
        txs_per_block: config.txs_per_block,
        builder_capacity: config.builder_capacity,
        max_in_flight_per_user: config.max_in_flight_per_user,
        inclusion_policy: config.inclusion_policy.as_str().into(),
        clock: config.clock.as_str().into(),
        block_time_secs: config.block_timestamp_increment_secs()?,
        block_time_ms: config.block_time_ms,
        state_projection: args.state_projection.as_str().into(),
        opening_policy: args.opening_policy.as_str().into(),
        anchor_confirmations: args.anchor_confirmations,
        base_fee_policy: config.base_fee_policy.as_str().into(),
        seed: config.seed,
    })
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

#[cfg(test)]
mod tests {
    use super::*;

    fn args(values: &[&str]) -> Args {
        let mut argv = vec!["ghostpool-harness"];
        argv.extend_from_slice(values);
        Args::try_parse_from(argv).unwrap()
    }

    fn try_args(values: &[&str]) -> clap::error::Result<Args> {
        let mut argv = vec!["ghostpool-harness"];
        argv.extend_from_slice(values);
        Args::try_parse_from(argv)
    }

    #[test]
    fn cli_rejects_zero_blocks() {
        let args = args(&["--blocks", "0"]);

        let err = local_stream_settings(&args, 1).unwrap_err().to_string();

        assert!(err.contains("blocks > 0"));
    }

    #[test]
    fn cli_rejects_zero_generated_users() {
        let err = parse_generated_users("generated:0")
            .unwrap_err()
            .to_string();

        assert!(err.contains("N > 0"));
    }

    #[test]
    fn cli_allows_zero_builder_capacity_for_empty_blocks() {
        let args = args(&["--builder-capacity", "0"]);

        let settings = local_stream_settings(&args, 1).unwrap();

        assert_eq!(settings.config.builder_capacity, 0);
    }

    #[test]
    fn cli_rejects_txs_per_block_above_user_count() {
        let args = args(&["--users", "generated:1", "--txs-per-block", "2"]);

        let err = local_stream_settings(&args, 1).unwrap_err().to_string();

        assert!(err.contains("txs-per-block"));
    }

    #[test]
    fn cli_defaults_to_virtual_none_nonce_only() {
        let args = args(&[]);

        let settings = local_stream_settings(&args, 1).unwrap();

        assert_eq!(settings.manifest_config.clock, "virtual");
        assert_eq!(settings.manifest_config.opening_policy, "none");
        assert_eq!(settings.manifest_config.state_projection, "nonce-only");
        assert_eq!(settings.manifest_config.base_fee_policy, "constant");
        assert_eq!(settings.manifest_config.anchor_confirmations, 0);
        assert_eq!(settings.manifest_config.block_time_ms, 12_000);
    }

    #[test]
    fn cli_supports_realtime_clock_and_base_fee_schedule() {
        let args = args(&[
            "--clock",
            "realtime",
            "--block-time-ms",
            "1",
            "--base-fee-policy",
            "schedule",
        ]);

        let settings = local_stream_settings(&args, 1).unwrap();

        assert_eq!(settings.config.clock, LocalStreamClockMode::Realtime);
        assert_eq!(
            settings.config.base_fee_policy,
            LocalBaseFeePolicy::Schedule
        );
        assert_eq!(settings.manifest_config.block_time_secs, 1);
    }

    #[test]
    fn cli_has_no_legacy_workload_selector() {
        let err = try_args(&["--workload", "single-tx"])
            .unwrap_err()
            .to_string();

        assert!(err.contains("unexpected argument '--workload'"));
    }
}
