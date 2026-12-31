//! Hardware-breakpoint kernel-function interception (`DR0`–`DR3`) across L1
//! and nested L2 guests.
//!
//! When no hook is installed, [`arm`] and [`apply_hardware`] return after a
//! single relaxed atomic load and arm zero intercepts. Once a hook is active,
//! `#DB` and `DR0`–`DR7` reads/writes are intercepted at both L1 and L2 so
//! guest debug registers remain virtualized while L0 runs entry/return
//! handlers against the active guest's memory.

use descriptors::Vector;
use kprobe::{
    Cpu, DR7_RESET, DebugFrame, DebugOutcome, DrAccess, DrFault, DrWriteEffect, GuestMemory,
    RFLAGS_RF, RegisterMutation,
};
use memory::{GuestPhysical, Linear, NestedTables};
use nested::Nested;
use partition::{Addressing, Partition};
use svm::{CleanBits, Event, ExitCode, exit::MovCr};
use vcpu::{Flow, Vcpu};
use x86_64::registers::control::Cr4Flags;

use crate::{
    deliver::Deliver,
    instruction::{self, Completion},
};

/// Decodes a `MOV DR0..=DR7` read or write exit code into `(register, write)`.
pub(crate) const fn dr_access(code: ExitCode) -> Option<(u8, bool)> {
    let bits = code.bits();
    if bits >= ExitCode::read_debug_register(0).bits()
        && bits <= ExitCode::read_debug_register(7).bits()
    {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "offset within DR0..=DR7 is 0..=7"
        )]
        Some((
            (bits - ExitCode::read_debug_register(0).bits()) as u8,
            false,
        ))
    } else if bits >= ExitCode::write_debug_register(0).bits()
        && bits <= ExitCode::write_debug_register(7).bits()
    {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "offset within DR0..=DR7 is 0..=7"
        )]
        Some((
            (bits - ExitCode::write_debug_register(0).bits()) as u8,
            true,
        ))
    } else {
        None
    }
}

/// Arms or clears `#DB` and `MOV DR0..=DR7` intercepts on both L1 and nested L2
/// control blocks before block selection.
pub(crate) fn arm(
    vcpu: &mut Vcpu,
    nested: Option<&mut Nested>,
    state: &mut Cpu,
    detour_stepping: bool,
) {
    let Some(plan) = state.plan() else {
        return;
    };
    if !state.is_armed() && plan.intercept {
        // SAFETY: host runs at CPL 0 after `#VMEXIT` with host DR7 breakpoints
        // disabled by hardware, so reading DR0..=DR3 is side-effect free.
        let live_dr = unsafe {
            [
                vcpu::read_debug_register(0),
                vcpu::read_debug_register(1),
                vcpu::read_debug_register(2),
                vcpu::read_debug_register(3),
            ]
        };
        let save = vcpu.primary_save();
        state.seed_guest_dr(live_dr, save.dr6, save.dr7);
    }
    let keep_debug = detour_stepping
        || nested.as_ref().is_some_and(|nested| {
            !vcpu
                .primary_control()
                .interrupt_control
                .virtual_gif_enable()
                && !nested.gif(vcpu)
        });
    vcpu.intercept_kprobe(plan.intercept, keep_debug);
    if let Some(nested) = nested {
        nested.intercept_kprobe(vcpu, plan.intercept, plan.dr7_mask, plan.l0_slots);
    }
}

/// Programs hardware `DR0`–`DR3` and forces L0's `DR7` enable bits into the
/// finally selected control block (primary L1 or auxiliary L2) right before
/// `VMRUN`.
pub(crate) fn apply_hardware(vcpu: &mut Vcpu, state: &mut Cpu) {
    let Some(plan) = state.plan() else {
        return;
    };
    let dirty = state.commit_plan(&plan);
    for idx in 0..4_u8 {
        if (dirty & (1 << idx)) != 0 {
            // SAFETY: host runs at CPL 0 with host DR7 breakpoints disabled
            // after `#VMEXIT`, so programming DR0..=DR3 affects only the guest.
            unsafe { vcpu::write_debug_register(idx, plan.dr[usize::from(idx)]) };
        }
    }
    let current_dr7 = vcpu.save().dr7;
    let effective = if plan.intercept {
        ((current_dr7 & !plan.dr7_mask) | plan.dr7_bits) | DR7_RESET
    } else {
        state.guest_dr7()
    };
    if current_dr7 != effective {
        vcpu.save_mut().dr7 = effective;
        vcpu.soil(CleanBits::DEBUG_REGISTERS);
    }
}

/// Handles an intercepted `#DB` exit for L1 (`running == None`) or L2
/// (`running == Some(tables)`).
///
/// Returns `true` when a guest-owned debug condition remains and must be
/// delivered (L1) or reflected/delivered (L2), or `false` when L0 consumed the
/// breakpoint completely and the guest should simply resume.
pub(crate) fn debug_exit(
    vcpu: &mut Vcpu,
    partition: &Partition,
    running: Option<NestedTables>,
    state: &mut Cpu,
) -> bool {
    let save = vcpu.save();
    let frame = DebugFrame {
        rip: save.rip,
        rsp: save.rsp,
        cr3: save.cr3,
        rcx: vcpu.registers().rcx,
        rax: save.rax,
        dr6: save.dr6,
        cpl: save.cpl,
    };
    let addressing = Addressing::from_vcpu(vcpu);
    let seed = config::serial_seed();
    let outcome = partition.with_running_memory(running, addressing, |guest| {
        let mut mem = RunningMemory { guest: &guest };
        state.debug_exception(&frame, &mut mem, &seed)
    });
    match outcome {
        DebugOutcome::GuestOnly { new_dr6 } => {
            vcpu.save_mut().dr6 = new_dr6;
            vcpu.soil(CleanBits::DEBUG_REGISTERS);
            true
        }
        DebugOutcome::Handled {
            new_dr6,
            mutation,
            deliver_guest_db,
            ..
        } => {
            let save = vcpu.save_mut();
            save.dr6 = new_dr6;
            match mutation {
                RegisterMutation::Resume => save.rflags |= RFLAGS_RF,
                RegisterMutation::Return { rax, rip, rsp } => {
                    save.rax = rax;
                    save.rip = rip;
                    save.rsp = rsp;
                }
                RegisterMutation::Redirect { rip } => {
                    save.rip = rip;
                }
            }
            vcpu.soil(CleanBits::DEBUG_REGISTERS);
            deliver_guest_db
        }
    }
}

/// Emulates an intercepted guest `MOV DR` read or write for `register`
/// (`0..=7`), hiding L0's breakpoints behind the per-vCPU shadow.
#[expect(
    clippy::too_many_arguments,
    reason = "shares the exit-handler calling shape with address_space::exit and task_priority::exit"
)]
pub(crate) fn dr_exit(
    vcpu: &mut Vcpu,
    partition: &Partition,
    running: Option<NestedTables>,
    register: u8,
    write: bool,
    state: &mut Cpu,
    deliver: &mut impl Deliver,
    completed: Completion,
) -> Flow {
    let gpr = match operand(vcpu, partition, running, register, write) {
        Ok(Some(gpr)) => gpr,
        Ok(None) => return Flow::Resume,
        Err(error) => return instruction::failed(vcpu, error, deliver),
    };
    let addressing = Addressing::from_vcpu(vcpu);
    let cpl = vcpu.save().cpl;
    let cr4_de =
        Cr4Flags::from_bits_retain(vcpu.save().cr4).contains(Cr4Flags::DEBUGGING_EXTENSIONS);

    if write {
        let value = narrowed(vcpu.gpr(gpr), addressing.long_mode());
        match state.write_dr(register, value, cpl, cr4_de) {
            DrAccess::Ok(effect) => {
                match effect {
                    DrWriteEffect::ShadowedOnly => {}
                    DrWriteEffect::HardwareDr { index, value } => {
                        // SAFETY: host runs at CPL 0 with host DR7 disabled.
                        unsafe { vcpu::write_debug_register(index, value) };
                    }
                    DrWriteEffect::VmcbDr6(dr6) => {
                        vcpu.save_mut().dr6 = dr6;
                        vcpu.soil(CleanBits::DEBUG_REGISTERS);
                    }
                    DrWriteEffect::VmcbDr7(dr7) => {
                        vcpu.save_mut().dr7 = dr7;
                        vcpu.soil(CleanBits::DEBUG_REGISTERS);
                    }
                }
                completed.apply(vcpu, deliver);
            }
            DrAccess::Fault(fault) => deliver_fault(vcpu, fault, deliver),
        }
    } else {
        match state.read_dr(register, cpl, cr4_de) {
            DrAccess::Ok(value) => {
                let written = narrowed(value, addressing.long_mode());
                vcpu.set_gpr(gpr, written);
                completed.apply(vcpu, deliver);
            }
            DrAccess::Fault(fault) => deliver_fault(vcpu, fault, deliver),
        }
    }
    Flow::Resume
}

fn deliver_fault(vcpu: &mut Vcpu, fault: DrFault, deliver: &mut impl Deliver) {
    let event = match fault {
        DrFault::GeneralProtection => Event::exception_with_code(Vector::GENERAL_PROTECTION, 0),
        DrFault::InvalidOpcode => Event::exception(Vector::INVALID_OPCODE),
        DrFault::DebugDetect => {
            vcpu.save_mut().dr6 |= 1 << 13;
            vcpu.soil(CleanBits::DEBUG_REGISTERS);
            Event::exception(Vector::DEBUG)
        }
    };
    deliver.exception(vcpu, event, None);
}

fn operand(
    vcpu: &Vcpu,
    partition: &Partition,
    running: Option<NestedTables>,
    register: u8,
    write: bool,
) -> Result<Option<u8>, emulate::EmulateError> {
    let reported = MovCr::from_bits(vcpu.control().exit_info_1);
    if reported.is_mov() {
        return Ok(Some(reported.register()));
    }
    partition.with_running_memory(running, Addressing::from_vcpu(vcpu), |guest| {
        emulate::debug_register_operand(vcpu, guest, register, write)
    })
}

const fn narrowed(value: u64, long_mode: bool) -> u64 {
    if long_mode {
        value
    } else {
        value & 0xFFFF_FFFF
    }
}

struct RunningMemory<'a, P: GuestPhysical> {
    guest: &'a Linear<'a, P>,
}

impl<P: GuestPhysical> GuestMemory for RunningMemory<'_, P> {
    fn read(&self, va: u64, out: &mut [u8]) -> bool {
        self.guest.read(va, out).is_ok()
    }

    fn write(&mut self, va: u64, data: &[u8]) -> bool {
        self.guest.write(va, data).is_ok()
    }
}
