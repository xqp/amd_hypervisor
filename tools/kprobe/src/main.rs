//! Installs, clears, and inspects hardware-breakpoint kernel-function
//! intercepts (`DR0`–`DR2` entry breakpoints + `DR3` return trap) in the pulzar
//! hypervisor underneath.
//!
//! ```text
//! kprobe install --address 0xfffff80012345678 [--kind nvidia-uuid | count]
//! kprobe clear
//! kprobe dump
//! ```
//!
//! Works from inside either an L1 guest or a nested L2 guest (for example
//! Windows under VBS/HVCI): the hypervisor answers the hypercall at any
//! privilege level, arms the hardware breakpoints across both L1 and L2, and
//! rewrites matching NVIDIA `D3DKMTEscape` GPU UUIDs system-wide from its
//! configured seed without modifying any guest code bytes.

use std::process::ExitCode;

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand, ValueEnum};
use hypercall::{Answer, Dump, KprobeDump, KprobeInstall, KprobeKind, Status};

/// Command-line interface for managing pulzar kernel-function intercepts.
#[derive(Debug, Parser)]
#[command(about, version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Installs or updates a hardware-breakpoint kernel-function intercept.
    Install(Install),
    /// Clears all installed hardware-breakpoint intercepts and disarms `#DB`.
    Clear,
    /// Prints every installed slot and its hit/rewrite/error counters.
    Dump,
}

#[derive(Debug, Args)]
struct Install {
    /// Kernel virtual address of the target function entry point (hex, with or
    /// without `0x`).
    #[arg(long, value_parser = parse_address)]
    address: u64,
    /// Action performed when the breakpoint fires.
    #[arg(long, value_enum, default_value_t = Kind::NvidiaUuid)]
    kind: Kind,
}

/// Supported kprobe handler kinds selectable from the command line.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum Kind {
    /// Intercepts `D3DKMTEscape` (`dxgkrnl!DxgkEscape` / `NtGdiDdDDIEscape`)
    /// and spoofs NVIDIA GPU UUIDs on return.
    NvidiaUuid,
    /// Counts entry hits without touching guest memory or arming a return trap.
    Count,
}

impl From<Kind> for KprobeKind {
    fn from(kind: Kind) -> Self {
        match kind {
            Kind::NvidiaUuid => Self::NvidiaDxgkEscapeUuid,
            Kind::Count => Self::CountOnly,
        }
    }
}

fn main() -> ExitCode {
    let result = match Cli::parse().command {
        Command::Install(args) => install(&args),
        Command::Clear => clear(),
        Command::Dump => dump(),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("kprobe: {error:#}");
            ExitCode::FAILURE
        }
    }
}

fn install(args: &Install) -> Result<()> {
    let spec = KprobeInstall {
        address: args.address,
        kind: KprobeKind::from(args.kind).bits(),
        flags: 0,
    };
    if !spec.valid() {
        bail!(
            "address {:#018x} is not a non-zero canonical x86-64 address",
            args.address
        );
    }
    let mut reply = KprobeDump::zeroed();
    served("install", hypercall::kprobe_install(&spec, &mut reply))?;
    print_dump(&reply)
}

fn clear() -> Result<()> {
    let mut reply = KprobeDump::zeroed();
    served("clear", hypercall::kprobe_clear(&mut reply))?;
    print_dump(&reply)
}

fn dump() -> Result<()> {
    let mut reply = KprobeDump::zeroed();
    served("dump", hypercall::kprobe_dump(&mut reply))?;
    print_dump(&reply)
}

fn print_dump(reply: &KprobeDump) -> Result<()> {
    reply
        .validate()
        .context("the hypervisor's reply is not one this build can read")?;
    println!(
        "active slots: {}/{} (cpu {}, cpl {})",
        reply.active,
        reply.slots.len(),
        reply.header.cpu_index,
        reply.header.cpl
    );
    println!(
        "{:>4}  {:>18}  {:<12}  {:>10}  {:>10}  {:>10}",
        "slot", "address", "kind", "hits", "rewrites", "errors"
    );
    for (index, slot) in reply.slots.iter().enumerate() {
        let kind_name = match KprobeKind::from_bits(slot.kind) {
            Some(KprobeKind::CountOnly) => "count",
            Some(KprobeKind::NvidiaDxgkEscapeUuid) => "nvidia-uuid",
            None if slot.address == 0 => "-",
            None => "unknown",
        };
        println!(
            "{index:>4}  {:#018x}  {kind_name:<12}  {:>10}  {:>10}  {:>10}",
            slot.address, slot.hits, slot.rewrites, slot.errors
        );
    }
    Ok(())
}

fn parse_address(raw: &str) -> Result<u64, String> {
    let cleaned = raw
        .trim()
        .strip_prefix("0x")
        .or_else(|| raw.trim().strip_prefix("0X"))
        .unwrap_or_else(|| raw.trim())
        .replace('_', "");
    u64::from_str_radix(&cleaned, 16)
        .map_err(|err| format!("invalid hexadecimal address '{raw}': {err}"))
}

fn served(name: &str, answer: Answer) -> Result<()> {
    match answer {
        Answer::Status(Status::Ok) => Ok(()),
        Answer::Status(status) => bail!("the hypervisor refused the {name} call: {status}"),
        Answer::Unknown(word) => bail!(
            "something intercepted the {name} call and answered {word:#018x}, which is not a \
             status this interface defines — this is probably not a pulzar guest"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::parse_address;

    #[test]
    fn parses_prefixed_and_bare_hex_addresses() {
        assert_eq!(
            parse_address("0xfffff801_12345678"),
            Ok(0xffff_f801_1234_5678)
        );
        assert_eq!(
            parse_address("0XFFFFF80112345678"),
            Ok(0xffff_f801_1234_5678)
        );
        assert_eq!(parse_address("fffff80112345678"), Ok(0xffff_f801_1234_5678));
        assert!(parse_address("not_hex").is_err());
    }
}
