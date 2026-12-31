//! Dumps the pulzar hypervisor's in-memory log ring buffer to stdout or a file.
//!
//! Usage:
//! - `hv-log` — prints the captured hypervisor log to stdout.
//! - `hv-log -o <path>` / `hv-log --output <path>` / `hv-log <path>` — writes
//!   the captured hypervisor log to `<path>`.
//! - `hv-log -f` / `hv-log --follow` — keeps reading, printing new log output
//!   as it is written and never returning (stop with Ctrl-C). Combine with `-o
//!   <path>` to stream to a file, or `--interval <ms>` to set the poll period
//!   (default 100 ms).
//!
//! Following drains the ring by its monotonic write counter: each read asks
//! only for what was logged since the last, so it streams without bound over
//! the fixed-size ring, as long as it keeps up. If it falls far enough behind
//! that the ring wraps past where it had read, the gap is reported inline as a
//! `bytes lost` marker rather than silently skipped.

use std::{
    env,
    fs::{self, File},
    io::{self, Write},
    path::PathBuf,
    process::ExitCode,
    thread,
    time::Duration,
};

use hypercall::{Answer, Dump, LogDump, Status};

/// Guest page size used to fault every page of the dump buffer before the
/// hypercall.
const PAGE_SIZE: usize = 4096;

/// Default period between reads in follow mode.
const DEFAULT_INTERVAL: Duration = Duration::from_millis(100);

/// What the command line asked for.
struct Args {
    /// Where to write the log, or stdout when `None`.
    output: Option<PathBuf>,
    /// Keep reading and streaming new output instead of dumping once.
    follow: bool,
    /// Period between reads in follow mode.
    interval: Duration,
}

fn main() -> ExitCode {
    let args = match parse_args(env::args().skip(1)) {
        Ok(args) => args,
        Err(msg) => {
            eprintln!("{msg}");
            return ExitCode::from(2);
        }
    };

    // SAFETY: `LogDump` is `#[repr(C)]` over integer fields and byte arrays,
    // so all-zeroes is a valid bit pattern. Allocating directly on the heap
    // avoids overflowing Windows' 1 MiB default thread stack for a 16 MiB dump.
    let mut dump: Box<LogDump> = unsafe { Box::<LogDump>::new_zeroed().assume_init() };
    fault_in(&mut dump);

    if args.follow {
        follow(&mut dump, &args)
    } else {
        once(&mut dump, args.output.as_deref())
    }
}

/// Reads the ring once and writes everything it holds to the chosen sink.
fn once(dump: &mut LogDump, output: Option<&std::path::Path>) -> ExitCode {
    if let Some(code) = read(dump, 0) {
        return code;
    }
    let bytes = dump.as_bytes();
    if let Some(path) = output {
        if let Err(err) = fs::write(path, bytes) {
            eprintln!("hv-log: failed to write {}: {err}", path.display());
            return ExitCode::FAILURE;
        }
        eprintln!(
            "hv-log: wrote {} bytes to {} (total logged: {} bytes)",
            bytes.len(),
            path.display(),
            dump.total_written
        );
    } else if let Err(err) = io::stdout().lock().write_all(bytes) {
        eprintln!("hv-log: failed to write to stdout: {err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

/// Streams new log output until the process is interrupted.
fn follow(dump: &mut LogDump, args: &Args) -> ExitCode {
    let mut sink: Box<dyn Write> = match &args.output {
        Some(path) => match File::create(path) {
            Ok(file) => Box::new(file),
            Err(err) => {
                eprintln!("hv-log: failed to create {}: {err}", path.display());
                return ExitCode::FAILURE;
            }
        },
        None => Box::new(io::stdout()),
    };

    let mut cursor = 0u64;
    loop {
        if let Some(code) = read(dump, cursor) {
            return code;
        }
        let advanced = dump.total_written != cursor;
        if dump.lost > 0 {
            let marker = format!(
                "\n--- hv-log: {} bytes lost (ring overflow) ---\n",
                dump.lost
            );
            if let Some(code) = emit(&mut sink, marker.as_bytes()) {
                return code;
            }
        }
        if let Some(code) = emit(&mut sink, dump.as_bytes()) {
            return code;
        }
        cursor = dump.total_written;
        if let Err(err) = sink.flush() {
            eprintln!("hv-log: failed to flush output: {err}");
            return ExitCode::FAILURE;
        }
        if !advanced && dump.lost == 0 {
            thread::sleep(args.interval);
        }
    }
}

/// Issues the dump hypercall for the bytes written after `cursor`, returning a
/// failing exit code when the hypercall or the dump did not come back usable.
fn read(dump: &mut LogDump, cursor: u64) -> Option<ExitCode> {
    match hypercall::log_dump(dump, cursor) {
        Answer::Status(Status::Ok) => {}
        Answer::Status(status) => {
            eprintln!("hv-log: hypercall refused with {status}");
            return Some(ExitCode::FAILURE);
        }
        Answer::Unknown(raw) => {
            eprintln!("hv-log: unexpected hypercall status {raw:#x}");
            return Some(ExitCode::FAILURE);
        }
    }
    if let Err(err) = dump.validate() {
        eprintln!("hv-log: dump validation failed: {err}");
        return Some(ExitCode::FAILURE);
    }
    None
}

/// Writes `bytes` to the sink, returning a failing exit code on error.
fn emit(sink: &mut dyn Write, bytes: &[u8]) -> Option<ExitCode> {
    if bytes.is_empty() {
        return None;
    }
    if let Err(err) = sink.write_all(bytes) {
        eprintln!("hv-log: failed to write output: {err}");
        return Some(ExitCode::FAILURE);
    }
    None
}

/// Parses `[-f|--follow] [-o <path>|--output <path>] [--interval <ms>]
/// [<path>]`.
fn parse_args<I: IntoIterator<Item = String>>(args: I) -> Result<Args, String> {
    const USAGE: &str =
        "usage: hv-log [-f|--follow] [--interval <ms>] [-o <file> | --output <file> | <file>]";
    let mut output = None;
    let mut follow = false;
    let mut interval = DEFAULT_INTERVAL;
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "-h" | "--help" => return Err(USAGE.into()),
            "-f" | "--follow" => follow = true,
            "-o" | "--output" => {
                let path = iter
                    .next()
                    .ok_or_else(|| "hv-log: missing file path after -o/--output".to_owned())?;
                output = Some(PathBuf::from(path));
            }
            "--interval" => {
                let ms = iter
                    .next()
                    .ok_or_else(|| "hv-log: missing milliseconds after --interval".to_owned())?;
                let ms = ms
                    .parse::<u64>()
                    .map_err(|_| format!("hv-log: invalid --interval value: {ms}"))?;
                interval = Duration::from_millis(ms);
            }
            _ if arg.starts_with('-') => return Err(format!("hv-log: unknown option: {arg}")),
            _ if output.is_none() => output = Some(PathBuf::from(arg)),
            _ => return Err("hv-log: unexpected extra arguments".into()),
        }
    }
    Ok(Args {
        output,
        follow,
        interval,
    })
}

/// Faults every page of `dump` into the guest's page tables with a volatile
/// write.
///
/// Windows satisfies large zeroed heap allocations with demand-zero pages that
/// have no present PTE until written; the hypervisor walks the guest's page
/// tables without injecting page faults, so untouched pages are refused as
/// unmapped.
fn fault_in(dump: &mut LogDump) {
    let base = core::ptr::from_mut(dump).cast::<u8>();
    let len = size_of::<LogDump>();
    let mut offset = 0;
    while offset < len {
        // SAFETY: `offset < size_of::<LogDump>()`, so `base.add(offset)` lies
        // within the uniquely borrowed `LogDump`, which is `#[repr(C)]` with
        // no padding so writing zero to any byte preserves a valid value.
        unsafe { base.add(offset).write_volatile(0) };
        offset += PAGE_SIZE;
    }
    // SAFETY: `len - 1 < size_of::<LogDump>()` (since `LogDump` is non-empty),
    // so the final byte lies within the uniquely borrowed `LogDump`.
    unsafe { base.add(len - 1).write_volatile(0) };
}
