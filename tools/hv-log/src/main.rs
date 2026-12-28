//! Dumps the pulzar hypervisor's in-memory log ring buffer to stdout or a file.
//!
//! Usage:
//! - `hv-log` — prints the captured hypervisor log to stdout.
//! - `hv-log -o <path>` / `hv-log --output <path>` / `hv-log <path>` — writes
//!   the captured hypervisor log to `<path>`.

use std::{
    env, fs,
    io::{self, Write},
    path::PathBuf,
    process::ExitCode,
};

use hypercall::{Answer, Dump, LogDump, Status};

fn main() -> ExitCode {
    let output_path = match parse_args(env::args().skip(1)) {
        Ok(path) => path,
        Err(msg) => {
            eprintln!("{msg}");
            return ExitCode::from(2);
        }
    };

    // SAFETY: `LogDump` is `#[repr(C)]` over integer fields and byte arrays,
    // so all-zeroes is a valid bit pattern. Allocating directly on the heap
    // avoids overflowing Windows' 1 MiB default thread stack for a 16 MiB dump.
    let mut dump: Box<LogDump> = unsafe { Box::<LogDump>::new_zeroed().assume_init() };
    match hypercall::log_dump(&mut dump) {
        Answer::Status(Status::Ok) => {}
        Answer::Status(status) => {
            eprintln!("hv-log: hypercall refused with {status}");
            return ExitCode::FAILURE;
        }
        Answer::Unknown(raw) => {
            eprintln!("hv-log: unexpected hypercall status {raw:#x}");
            return ExitCode::FAILURE;
        }
    }

    if let Err(err) = dump.validate() {
        eprintln!("hv-log: dump validation failed: {err}");
        return ExitCode::FAILURE;
    }

    let bytes = dump.as_bytes();
    if let Some(path) = output_path {
        if let Err(err) = fs::write(&path, bytes) {
            eprintln!("hv-log: failed to write {}: {err}", path.display());
            return ExitCode::FAILURE;
        }
        eprintln!(
            "hv-log: wrote {} bytes to {} (total logged: {} bytes)",
            bytes.len(),
            path.display(),
            dump.total_written
        );
    } else {
        let mut stdout = io::stdout().lock();
        if let Err(err) = stdout.write_all(bytes) {
            eprintln!("hv-log: failed to write to stdout: {err}");
            return ExitCode::FAILURE;
        }
    }
    ExitCode::SUCCESS
}

/// Parses optional `-o <path>` / `--output <path>` / `<path>` arguments.
fn parse_args<I: IntoIterator<Item = String>>(args: I) -> Result<Option<PathBuf>, String> {
    let mut iter = args.into_iter();
    let Some(first) = iter.next() else {
        return Ok(None);
    };
    if first == "-h" || first == "--help" {
        return Err("usage: hv-log [-o <file> | --output <file> | <file>]".into());
    }
    if first == "-o" || first == "--output" {
        let path = iter
            .next()
            .ok_or_else(|| "hv-log: missing file path after -o/--output".to_owned())?;
        if iter.next().is_some() {
            return Err("hv-log: unexpected extra arguments".into());
        }
        return Ok(Some(PathBuf::from(path)));
    }
    if iter.next().is_some() {
        return Err("hv-log: unexpected extra arguments".into());
    }
    Ok(Some(PathBuf::from(first)))
}
