//! NVIDIA GSP-RM RPC interposition for deterministic GPU UUID spoofing.
//!
//! Modern NVIDIA GPUs (Turing and newer) run their Resource Manager inside the
//! on-die GPU System Processor (GSP) and communicate with the host driver over
//! shared-memory ring buffers (`cmdq` / `msgq`) signaled via BAR0 doorbells.
//! This driver traps writes to the 4 KiB BAR0 GSP register page (`0x110000`)
//! per NVIDIA GPU, which holds both:
//!
//! - The GSP Falcon mailbox registers (`NV_PGSP_FALCON_MAILBOX0/1`), to learn
//!   the physical addresses of `cmdq` and `msgq` from `libos_init_args` at GSP
//!   boot.
//! - The GSP doorbell register (`NV_PGSP_QUEUE_HEAD`), to watch for
//!   `NV2080_CTRL_CMD_GPU_GET_GID_INFO` RPCs, wait for the GSP's reply in
//!   `msgq`, replace the returned GPU UUID deterministically from
//!   [`config::serial_seed`], and update the `GSP_MSG_QUEUE_ELEMENT` checksum.
//!
//! Reads never trap, and non-`GET_GID_INFO` doorbell writes are forwarded on a
//! fast path with no waiting and no allocation. Every unexpected condition
//! fails open with a warning so the guest always boots.
//!
//! # PMU capture-only instrumentation (CPU-RM)
//!
//! Consumer Ada Lovelace under Windows uses CPU-RM, where the GSP queue path
//! never fires and the GPU GID is instead computed on-die by the PMU and
//! delivered to the driver over a message queue (FBQ) by DMA. To locate that
//! buffer without modifying the guest, the PMU register page (`0x10a000`) is
//! write-trapped purely to observe: every write is forwarded to hardware
//! unchanged and a bounded prefix of the register-write sequence is logged.
//! Nothing is scanned or patched here — the PMU rings its doorbells
//! continuously, so once the small log budget is spent the write path reduces
//! to a forward plus one atomic load.

#![no_std]

extern crate alloc;

mod controller;
pub mod protocol;
mod regs;
pub mod uuid;

use alloc::vec::Vec;

use log::{info, warn};
use npt::Change;
use paging::PagingError;
use partition::{Partition, PartitionError};
use pci::PciError;
use spin::Once;
use thiserror::Error;

use crate::controller::Controller;

/// The NVIDIA GPUs taken over at `ExitBootServices`.
static ADOPTED: Once<Vec<&'static Controller>> = Once::new();

/// Interposes every NVIDIA display controller the machine has.
///
/// Called once on the boot processor inside `ExitBootServices` before the
/// guest's other processors are started. A GPU whose BAR0 cannot be probed or
/// trapped is left alone with a warning so the guest still boots.
///
/// # Errors
///
/// Returns [`NvidiaError::AlreadyAdopted`] on a second call,
/// [`NvidiaError::Pci`] if PCI topology was never surveyed,
/// [`NvidiaError::Paging`] if the host address space is unavailable, or
/// [`NvidiaError::Partition`] if the NPT barrier could not be paid.
pub fn adopt(partition: &'static Partition) -> Result<(), NvidiaError> {
    if ADOPTED.is_completed() {
        return Err(NvidiaError::AlreadyAdopted);
    }
    let topology = pci::topology()?;
    let (controllers, owed) = paging::with(|space| {
        let mut controllers = Vec::new();
        let mut owed = Change::None;
        let mut iommu_cache: Option<(pci::Segment, Option<&'static iommu::Iommu>)> = None;
        for function in topology.functions().iter().filter(|function| {
            function.vendor() == regs::VENDOR_NVIDIA
                && function.class().base() == regs::CLASS_DISPLAY
        }) {
            let segment = function.address().segment();
            let unit = match iommu_cache {
                Some((cached, found)) if cached == segment => found,
                _ => {
                    let found = iommu::Iommu::discover(space, topology, segment);
                    iommu_cache = Some((segment, found));
                    found
                }
            };
            let translator = iommu::Translator::new(unit, function.address());
            let controller = match Controller::take(partition, space, function, translator) {
                Ok(controller) => controller,
                Err(error) => {
                    warn!("nvidia: {} was left alone: {error}", function.address());
                    continue;
                }
            };
            match partition.interpose(space, Controller::regions(controller)) {
                Ok(change) => {
                    owed = owed.and(change);
                    controller.describe();
                    controllers.push(controller);
                }
                Err(error) => {
                    warn!(
                        "nvidia: {} was left alone: its regions could not be trapped: {error}",
                        function.address()
                    );
                }
            }
        }
        Ok::<_, NvidiaError>((controllers, owed))
    })??;
    partition.barrier(owed)?;
    if controllers.is_empty() {
        info!("nvidia: no NVIDIA GPU was taken over");
    }
    ADOPTED.call_once(|| controllers);
    Ok(())
}

/// Why the machine's NVIDIA GPUs could not be taken over.
#[derive(Debug, Error)]
pub enum NvidiaError {
    /// `adopt` was called more than once.
    #[error("the machine's nvidia gpus were already taken over")]
    AlreadyAdopted,
    /// PCI topology was never surveyed or config space could not be read.
    #[error(transparent)]
    Pci(#[from] PciError),
    /// The host address space was not available or mapping BAR0 failed.
    #[error(transparent)]
    Paging(#[from] PagingError),
    /// The NPT regions could not be trapped or the barrier could not be paid.
    #[error(transparent)]
    Partition(#[from] PartitionError),
    /// BAR0 decodes nothing or is not a memory BAR.
    #[error("bar0 decodes nothing")]
    Unaddressed,
    /// BAR0 does not cover the GSP mailbox and doorbell pages.
    #[error("bar0 is {bytes:#x} bytes, too small for GSP mailbox and doorbell pages")]
    TooSmall {
        /// How many bytes BAR0 decodes.
        bytes: u64,
    },
    /// BAR0 is not aligned to a 4 KiB page boundary.
    #[error("bar0 starts at {base:#x}, which is not a page boundary")]
    Misaligned {
        /// Where BAR0 starts.
        base: u64,
    },
}
