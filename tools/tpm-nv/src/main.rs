//! Saves the pulzar vTPM's NV memory to a file.
//!
//! The vTPM keeps its state — the keys, the counters, and anything sealed to
//! it, such as `BitLocker`'s volume master key — in NV memory that lives only
//! in RAM while the machine is on. The loader reads a file named `\pulzar.nv`
//! from the boot volume at the next boot and hands it to the hypervisor, which
//! resumes the TPM from it instead of manufacturing a fresh one. This tool
//! reads that NV memory out of the running hypervisor and writes it to the
//! file, so run it before every shutdown — a shutdown scheduled task is the
//! usual place — with the output pointed at `\pulzar.nv` on the pulzar boot
//! volume.
//!
//! Usage:
//! - `tpm-nv -o <path>` / `tpm-nv --output <path>` / `tpm-nv <path>` — writes
//!   the NV memory to `<path>`.
//! - `tpm-nv` — writes it to `pulzar.nv` in the current directory.

use std::{env, fs, path::PathBuf, process::ExitCode, thread, time::Duration};

use hypercall::{Answer, Dump, Status, VtpmNv, VtpmNvPresent};

/// Guest page size used to fault every page of the buffer before the hypercall.
const PAGE_SIZE: usize = 4096;

/// How many times to ask for the block before giving up: the hypervisor refuses
/// to read it while the TPM is running a command, which never lasts long.
const ATTEMPTS: u32 = 50;

/// How long to wait between attempts while the TPM is busy.
const RETRY: Duration = Duration::from_millis(100);

fn main() -> ExitCode {
    let output_path = match parse_args(env::args().skip(1)) {
        Ok(path) => path,
        Err(msg) => {
            eprintln!("{msg}");
            return ExitCode::from(2);
        }
    };

    // SAFETY: `VtpmNv` is `#[repr(C)]` over integer fields and a byte array, so
    // all-zeroes is a valid bit pattern. Allocated on the heap so the 16 KiB
    // block need not sit on the stack.
    let mut nv: Box<VtpmNv> = unsafe { Box::<VtpmNv>::new_zeroed().assume_init() };

    let mut attempt = 0;
    loop {
        fault_in(&mut nv);
        match hypercall::vtpm_nv_read(&mut nv) {
            Answer::Status(Status::Ok) => {}
            Answer::Status(status) => {
                eprintln!("tpm-nv: hypercall refused with {status}");
                return ExitCode::FAILURE;
            }
            Answer::Unknown(raw) => {
                eprintln!("tpm-nv: unexpected hypercall status {raw:#x}");
                return ExitCode::FAILURE;
            }
        }
        if let Err(err) = nv.validate() {
            eprintln!("tpm-nv: answer validation failed: {err}");
            return ExitCode::FAILURE;
        }
        if nv.header.present.contains(VtpmNvPresent::BLOCK) {
            break;
        }
        attempt += 1;
        if attempt >= ATTEMPTS {
            eprintln!(
                "tpm-nv: the TPM stayed busy for {ATTEMPTS} attempts; its NV memory was not saved"
            );
            return ExitCode::FAILURE;
        }
        thread::sleep(RETRY);
    }

    if let Err(err) = fs::write(&output_path, &nv.block[..]) {
        eprintln!("tpm-nv: failed to write {}: {err}", output_path.display());
        return ExitCode::FAILURE;
    }
    eprintln!(
        "tpm-nv: wrote {} bytes of TPM NV memory to {}",
        nv.block.len(),
        output_path.display()
    );
    ExitCode::SUCCESS
}

/// Parses optional `-o <path>` / `--output <path>` / `<path>` arguments.
fn parse_args<I: IntoIterator<Item = String>>(args: I) -> Result<PathBuf, String> {
    let mut iter = args.into_iter();
    let Some(first) = iter.next() else {
        return Ok(PathBuf::from("pulzar.nv"));
    };
    if first == "-h" || first == "--help" {
        return Err("usage: tpm-nv [-o <file> | --output <file> | <file>]".into());
    }
    if first == "-o" || first == "--output" {
        let path = iter
            .next()
            .ok_or_else(|| "tpm-nv: missing file path after -o/--output".to_owned())?;
        if iter.next().is_some() {
            return Err("tpm-nv: unexpected extra arguments".into());
        }
        return Ok(PathBuf::from(path));
    }
    if iter.next().is_some() {
        return Err("tpm-nv: unexpected extra arguments".into());
    }
    Ok(PathBuf::from(first))
}

/// Faults every page of `nv` into the guest's page tables with a volatile
/// write.
///
/// Windows satisfies large zeroed heap allocations with demand-zero pages that
/// have no present PTE until written; the hypervisor walks the guest's page
/// tables without injecting page faults, so untouched pages are refused as
/// unmapped.
fn fault_in(nv: &mut VtpmNv) {
    let base = core::ptr::from_mut(nv).cast::<u8>();
    let len = size_of::<VtpmNv>();
    let mut offset = 0;
    while offset < len {
        // SAFETY: `offset < size_of::<VtpmNv>()`, so `base.add(offset)` lies
        // within the uniquely borrowed `VtpmNv`, which is `#[repr(C)]` with no
        // padding so writing zero to any byte preserves a valid value.
        unsafe { base.add(offset).write_volatile(0) };
        offset += PAGE_SIZE;
    }
    // SAFETY: `len - 1 < size_of::<VtpmNv>()` (it is non-empty), so the final
    // byte lies within the uniquely borrowed `VtpmNv`.
    unsafe { base.add(len - 1).write_volatile(0) };
}
