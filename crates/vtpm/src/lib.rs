//! The TPM 2.0 the guest is given: running the TPM's own guest, and the
//! interface the guest drives it through.
//!
//! The TPM is code that runs as a guest of its own, built by `tpm-guest`.
//! This crate is the hypervisor's side of it: loading that guest, deciding
//! when each processor runs it, presenting the command response buffer
//! interface the machine's firmware described, and handing the PCR values the
//! firmware measured into it.
//!
//! # Shape
//!
//! - [`Memory`] is the TPM's guest in memory: its image, its stack, its mailbox
//!   and its paging in frames of the chunk, and the nested tables that are the
//!   whole of what it can reach.
//! - [`block::create`] builds its control block: the state it starts in, and
//!   everything it is not allowed to do.
//! - [`Enclave`] is the guest ready to run, and [`Enclave::run_slice`] runs it
//!   on the calling processor in the place of the guest that processor was
//!   running, for as long as the caller lets it and it has something to do. A
//!   guest that faults is never run again, and [`FAILURE_RESPONSE`] is what the
//!   machine's guest is answered in its place.
//! - [`start`] makes the one TPM the machine has, its TPM powered on, before
//!   the machine's guest first runs, and starts scheduling it.
//! - [`take_over`] makes it the machine's TPM at the end of firmware's boot
//!   services, and presents it where the machine's was, as a [`crb::Device`]
//!   the duty tick polls.
//! - [`schedule`] decides when it runs: in the guest's halts and waits first,
//!   and in forced slices of the guest's time only for work that has waited too
//!   long.
//! - [`report`] writes what all of it is doing into a dump a guest's debugging
//!   tool reads.

#![no_std]

extern crate alloc;

pub mod block;
pub mod crb;
mod enclave;
mod failure;
mod mailbox;
mod memory;
mod nv;
pub mod schedule;
mod takeover;

use acpi::AcpiError;
use clock::Kind;
use cpu::CpuError;
use hypercall::{VtpmDump, VtpmPresent};
use ipi::IpiError;
use npt::NptError;
use paging::{DirectMap, Frames, PagingError};
use partition::PartitionError;
use spin::Once;
use thiserror::Error;
use tpm::TpmError;
use vcpu::{Vcpu, VcpuError};
use vlapic::VlapicError;

use crate::crb::geometry::GeometryError;
pub use crate::{
    enclave::{Enclave, Ended},
    failure::FAILURE_RESPONSE,
    memory::Memory,
    takeover::take_over,
};

/// Why the TPM's guest could not be set up.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum VtpmError {
    /// The processor has no pages of a gigabyte, which the guest's own paging
    /// maps its memory with.
    #[error("this processor has no 1 GiB pages, which the TPM's guest is built to map with")]
    NoGibPages,
    /// The chunk has no frame left for the guest's memory.
    #[error("the reserved chunk has no frame left for the TPM's guest")]
    OutOfFrames,
    /// The window onto physical memory does not reach a frame of the guest's.
    #[error("physical {phys:#x} is outside the window onto physical memory")]
    Unreachable {
        /// The frame that could not be reached.
        phys: u64,
    },
    /// The nested tables describing the guest's memory could not be built.
    #[error(transparent)]
    Npt(#[from] NptError),
    /// The guest's control block could not be made, or the processor cannot
    /// set extended state aside for it.
    #[error(transparent)]
    Vcpu(#[from] VcpuError),
    /// No address space identifier is left for the guest.
    #[error(transparent)]
    Partition(#[from] PartitionError),
    /// The processors are not known yet, so there is nobody to schedule the
    /// guest on.
    #[error(transparent)]
    Cpu(#[from] CpuError),
    /// No interprocessor interrupt is left to ask a processor for its time
    /// with.
    #[error(transparent)]
    Ipi(#[from] IpiError),
    /// The clock does not keep time with the time-stamp counter, so there is
    /// no rate the guest can keep its own time by.
    #[error("the clock keeps no time-stamp counter rate for the TPM to keep its time by")]
    NoTimestampRate,
    /// The guest failed.
    #[error("the TPM's guest failed")]
    Failed,
    /// The guest stopped without answering what it was asked.
    #[error("the TPM's guest stopped without answering")]
    Unanswered,
    /// The guest's TPM did not power on.
    #[error("the TPM did not power on, response code {code:#x}")]
    PowerOn {
        /// The TPM's response code for it.
        code: u32,
    },
    /// The guest's TPM did not do what it was asked.
    #[error("the TPM refused request {request}, response code {code:#x}")]
    Refused {
        /// The request, one of [`tpm_guest::layout::request`]'s.
        request: u32,
        /// The TPM's response code for it.
        code: u32,
    },
    /// The interface spans more pages than the window the guest reaches it
    /// through.
    #[error("{pages} pages do not fit the TPM's window")]
    WindowFull {
        /// How many pages there are.
        pages: usize,
    },
    /// Firmware describes no TPM.
    #[error("firmware describes no TPM 2.0")]
    NoTpm,
    /// Firmware's tables could not be read, or the TPM's device not found.
    #[error(transparent)]
    Acpi(#[from] AcpiError),
    /// The machine's TPM could not be read.
    #[error(transparent)]
    Tpm(#[from] TpmError),
    /// The machine's TPM is where its interface cannot be presented.
    #[error(transparent)]
    Geometry(#[from] GeometryError),
    /// The machine's TPM's pages could not be mapped, or the address space
    /// is not the machine's yet.
    #[error(transparent)]
    Paging(#[from] PagingError),
    /// The TPM was never started, so there is none to present.
    #[error("the TPM was not started")]
    NotStarted,
    /// The timer would not keep the deadline the interface's poll runs on.
    #[error("the timer keeps no deadline for the TPM's interface to be polled on: {0}")]
    Deadline(VlapicError),
    /// A request's input does not fit the mailbox.
    #[error("a request's input of {bytes} bytes does not fit the mailbox")]
    TooLarge {
        /// How many bytes it is.
        bytes: usize,
    },
}

/// Writes what the TPM is doing into the sections of `dump`, and answers
/// which of them it wrote.
///
/// The takeover's record always, the TPM's guest and the scheduler once the
/// TPM was started, and the interface once it is presented. The header is
/// the caller's.
pub fn report(dump: &mut VtpmDump) -> VtpmPresent {
    let mut present = VtpmPresent::TAKEOVER;
    dump.takeover = takeover::record();
    if let Some(enclave) = ENCLAVE.get() {
        dump.enclave = enclave.report();
        present |= VtpmPresent::ENCLAVE;
    }
    if let Some(schedule) = schedule::report() {
        dump.schedule = schedule;
        present |= VtpmPresent::SCHEDULE;
    }
    if let Some(device) = takeover::device() {
        (dump.interface, dump.commands) = device.report();
        present |= VtpmPresent::INTERFACE | VtpmPresent::COMMANDS;
    }
    present
}

/// The machine's one TPM, once it has been started.
static ENCLAVE: Once<Enclave> = Once::new();

/// Loads the TPM's guest and powers its TPM on, as a TPM just manufactured,
/// on the processor `on` runs on, starts scheduling it, and answers it — once:
/// every later call answers the same TPM.
///
/// For bring-up, before the machine's guest first runs. Nothing else is
/// running then, so the TPM is powered on in one slice that runs until it has
/// answered, however long that takes. The TPM keeps its time by the
/// time-stamp counter, at the rate the clock measured, and so does the
/// scheduler.
///
/// # Errors
///
/// [`VtpmError::NoTimestampRate`] if the clock keeps time by another counter;
/// as [`Enclave::create`] if the guest cannot be set up;
/// [`VtpmError::Failed`], [`VtpmError::Unanswered`] or
/// [`VtpmError::PowerOn`] if its TPM did not power on; or
/// [`VtpmError::Ipi`] if it cannot be scheduled. A call that fails leaves
/// nothing scheduled, and the frames and identifier it took are not given
/// back.
///
/// # Safety
///
/// [`vcpu::xstate::enable`] has run on the calling processor.
pub unsafe fn start(
    frames: &mut Frames,
    window: DirectMap,
    on: &Vcpu,
    restore: Option<&[u8]>,
) -> Result<&'static Enclave, VtpmError> {
    let rate = clock::source()
        .filter(|source| source.kind() == Kind::Tsc)
        .ok_or(VtpmError::NoTimestampRate)?
        .frequency()
        .hz();
    let enclave = ENCLAVE.try_call_once(|| {
        let enclave = Enclave::create(frames, window)?;
        // SAFETY: the caller guarantees what a slice requires.
        unsafe { enclave.power_on(on, rate, restore) }?;
        Ok::<_, VtpmError>(enclave)
    })?;
    schedule::install(enclave, rate)?;
    Ok(enclave)
}

/// How many bytes the TPM's NV memory is: the size a block to restore from
/// must be, and the size [`export_nv`] writes.
#[must_use]
pub const fn nv_size() -> usize {
    nv::SIZE
}

/// Reads the TPM's NV memory out into `into`, which must be [`nv_size`] bytes,
/// for the hypervisor to save so the TPM resumes from it after a power cycle.
///
/// Answers whether it did: it does not before the TPM is started, nor while it
/// is running a command, which is when the block changes — so a caller that is
/// refused reads it again once the TPM is idle.
#[must_use]
pub fn export_nv(into: &mut [u8]) -> bool {
    ENCLAVE.get().is_some_and(|enclave| enclave.export_nv(into))
}
