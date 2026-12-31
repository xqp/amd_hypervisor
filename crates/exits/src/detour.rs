//! NPT execute-trap (`NX=1`) kernel-function detour exit handlers.
//!
//! When no detour is installed, [`fetch_fault`] returns `None` after a single
//! relaxed atomic load and adds zero overhead to ordinary nested page faults.
//! While detours are active, instruction-fetch faults on detour-managed 4 KiB
//! pages are answered here: hooked entry points perform their action directly,
//! while non-hooked instructions on the same page single-step with `RFLAGS.TF`
//! and a refcounted temporary `NX=0` window.

use detour::{Cpu, FetchFrame, FetchOutcome, GuestMemory, RFLAGS_TF, StepOutcome};
use log::warn;
use memory::{GuestPhysical, Linear};
use partition::{Addressing, Partition};
use svm::{CleanBits, exit::NestedPageFault};
use vcpu::{Flow, Vcpu};
use x86_64::PhysAddr;

/// Handles an instruction-fetch NPF on a detour-managed page, or returns
/// `None` so the ordinary NPF handler answers the fault.
pub(crate) fn fetch_fault(vcpu: &mut Vcpu, partition: &Partition, state: &mut Cpu) -> Option<Flow> {
    if !::detour::any_active() {
        return None;
    }
    let cause = NestedPageFault::from_bits(vcpu.control().exit_info_1);
    if !cause.instruction_fetch() {
        return None;
    }
    let gpa = PhysAddr::try_new(vcpu.control().exit_info_2).ok()?;
    let save = vcpu.save();
    let frame = FetchFrame {
        rip: save.rip,
        rsp: save.rsp,
        rflags: save.rflags,
        gpa,
        cpl: save.cpl,
    };
    let addressing = Addressing::from_vcpu(vcpu);
    let outcome = partition.with_memory(addressing, |guest| {
        let mem = LinearMemory { guest: &guest };
        state.fetch_fault(&frame, &mem)
    });
    match outcome {
        FetchOutcome::NotOurs => None,
        FetchOutcome::Return { rax, rip, rsp } => {
            let save = vcpu.save_mut();
            save.rax = rax;
            save.rip = rip;
            save.rsp = rsp;
            Some(Flow::Resume)
        }
        FetchOutcome::Redirect { rip } => {
            vcpu.save_mut().rip = rip;
            Some(Flow::Resume)
        }
        FetchOutcome::SingleStep {
            page,
            allow_execute,
        } => {
            if allow_execute && let Err(error) = partition.set_execute(page, true) {
                warn!("exits: detour failed to allow execute on {page:#x}: {error}");
            }
            // Flush local TLB so the CPU observes `NX = 0` immediately on resume.
            vcpu.flush();
            vcpu.save_mut().rflags |= RFLAGS_TF;
            vcpu.intercept_debug(true);
            Some(Flow::Resume)
        }
    }
}

/// Completes a detour single-step on `#DB` exit.
///
/// Returns `None` when this processor was not single-stepping a detour page,
/// or `Some(deliver_guest_db)` when the single-step was consumed.
pub(crate) fn debug_step(
    vcpu: &mut Vcpu,
    partition: &Partition,
    state: &mut Cpu,
    keep_debug: bool,
) -> Option<bool> {
    if !state.is_stepping() {
        return None;
    }
    let dr6 = vcpu.save().dr6;
    match state.debug_step(dr6) {
        StepOutcome::NotOurs => None,
        StepOutcome::Completed {
            page,
            deny_execute,
            clear_tf,
            new_dr6,
            deliver_guest_db,
        } => {
            if deny_execute {
                match partition.set_execute(page, false) {
                    Ok(change) => {
                        if let Err(error) = partition.barrier(change) {
                            warn!(
                                "exits: detour barrier failed after re-arming NX on {page:#x}: {error}"
                            );
                        }
                    }
                    Err(error) => {
                        warn!("exits: detour failed to re-arm NX on {page:#x}: {error}");
                    }
                }
            }
            let save = vcpu.save_mut();
            if clear_tf {
                save.rflags &= !RFLAGS_TF;
            }
            save.dr6 = new_dr6;
            vcpu.soil(CleanBits::DEBUG_REGISTERS);
            if !keep_debug {
                vcpu.intercept_debug(false);
            }
            Some(deliver_guest_db)
        }
    }
}

struct LinearMemory<'a, P: GuestPhysical> {
    guest: &'a Linear<'a, P>,
}

impl<P: GuestPhysical> GuestMemory for LinearMemory<'_, P> {
    fn read(&self, va: u64, out: &mut [u8]) -> bool {
        self.guest.read(va, out).is_ok()
    }
}
