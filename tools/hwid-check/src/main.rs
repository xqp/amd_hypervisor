//! Windows HWID consistency, cross-check, and baseline-drift checker.
//!
//! Collects hardware, firmware, TPM, UEFI, storage, network, display,
//! peripheral, registry, and kernel-memory (`KUSER_SHARED_DATA`) identifiers,
//! runs cross-checks and plausibility checks, and optionally saves or diffs
//! against a baseline snapshot.

mod checks;
mod collect;
mod report;

use std::{path::PathBuf, process::ExitCode};

use anyhow::Result;
use clap::Parser;

use crate::report::{Severity, Snapshot, print_report};

/// Command-line options for `hwid-check`.
#[derive(Debug, Parser)]
#[command(
    name = "hwid-check",
    about = "Prueft Windows HWID-Quellen auf Konsistenz, Auffaelligkeiten und Baseline-Drift"
)]
struct Args {
    /// Alle gesammelten Rohwerte und INFO-Eintraege anzeigen.
    #[arg(short, long)]
    verbose: bool,

    /// Aktuellen HWID-Snapshot als Baseline in eine Datei speichern.
    #[arg(long, value_name = "PATH")]
    save: Option<PathBuf>,

    /// Aktuelle HWID-Werte gegen eine zuvor gespeicherte Baseline vergleichen.
    #[arg(long, value_name = "PATH")]
    compare: Option<PathBuf>,
}

fn main() -> Result<ExitCode> {
    let args = Args::parse();

    let data = collect::collect_all();
    let (findings, snapshot) = checks::evaluate(&data);

    let drifts = if let Some(baseline_path) = &args.compare {
        let baseline = Snapshot::load(baseline_path)?;
        baseline.diff(&snapshot)
    } else {
        Vec::new()
    };

    print_report(&findings, &snapshot, &drifts, args.verbose);

    if let Some(save_path) = &args.save {
        snapshot.save(save_path)?;
        println!("\nBaseline gespeichert: {}", save_path.display());
    }

    let has_fail = findings.iter().any(|f| f.severity == Severity::Fail) || !drifts.is_empty();
    Ok(if has_fail {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    })
}
