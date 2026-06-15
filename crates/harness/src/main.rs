mod config;
mod csv;
mod dataset;
mod error;
mod execution;
mod figure_inputs;
mod metrics;
mod params;
mod plan;
mod proof;
mod reduce;
mod report;
mod runner;
mod runtime;

use std::path::PathBuf;

use clap::{Parser, Subcommand};

use crate::error::HarnessResult;

#[derive(Debug, Parser)]
#[command(name = "ghostpool-harness")]
#[command(about = "Minimal GhostPool paper measurement harness")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Expand a human-authored config into explicit run rows.
    Plan {
        config: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    /// Execute a plan and write datasets under a run root.
    Run {
        plan: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    /// Write figure-ready CSV inputs from a run root.
    #[command(name = "figure-inputs", alias = "plot")]
    FigureInputs {
        run_root: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    /// Write a concise human-readable report from a run root.
    Report {
        run_root: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
}

fn main() {
    if let Err(error) = run() {
        eprintln!("error: {error}");
        std::process::exit(1);
    }
}

fn run() -> HarnessResult<()> {
    let cli = Cli::parse();
    let command_line = std::env::args().collect::<Vec<_>>().join(" ");

    match cli.command {
        Command::Plan { config, out } => {
            let plan = config::load_plan_config(&config)?;
            dataset::write_json_pretty(&out, &plan)?;
        }
        Command::Run { plan, out } => {
            let plan_file = dataset::read_plan_file(&plan)?;
            runner::execute_plan(&plan_file, &plan, &out, command_line)?;
        }
        Command::FigureInputs { run_root, out } => {
            figure_inputs::write_figure_inputs(&run_root, &out)?;
        }
        Command::Report { run_root, out } => {
            report::write_report_from_run_root(&run_root, &out)?;
        }
    }

    Ok(())
}
