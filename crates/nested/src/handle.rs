//! The exits of a guest's guest that this hypervisor answers.
//!
//! An exit the guest asked to be told of goes to it; the rest are this
//! hypervisor's, and what each is owed is decided here — the exit the guest's
//! guest took has to be answered as a machine of the guest's own would have
//! answered it, which for most of them is the way the guest itself would be
//! answered:
//!
//! - a physical interrupt or non-maskable interrupt has been taken by the host
//!   already, and is answered by having happened;
//! - `CPUID` is answered with what the guest is told, because its guest must
//!   not learn more of the machine than the guest knows — and where the guest
//!   asked for it, with what the guest answered the same question before
//!   ([`crate::recall`]), if it has;
//! - a model-specific register is the guest's own register, where the guest
//!   left the access to its guest — the guest's interrupt controller, its
//!   memory-type ranges, the extension's registers — or the guest's guest's
//!   own, where a `VMRUN` swaps the register per guest;
//! - `HLT` halts the guest's processor until something could wake the guest's
//!   guest or would end its run;
//! - `MONITOR` and `MONITORX` arm the monitor this hypervisor keeps for the
//!   guest's processor, on the line the guest's guest's address lands in;
//! - `MWAIT` and `MWAITX` wait on that monitor as the guest's processor would,
//!   or go to the guest as the exit it asked for — the conditional one where
//!   the monitor would have let its guest wait, the unconditional one
//!   otherwise;
//! - the extension's instructions the guest left to its guest are carried out
//!   against the guest's guest, never against the machine;
//! - `CR8`, where the guest does not virtualize interrupt masking for its
//!   guest, is the guest's own task priority, as a machine of its own would
//!   make it;
//! - the virtual-interrupt exit this hypervisor armed as a window of its own is
//!   answered by closing the window: the next entry finds out what the guest's
//!   guest can now be given;
//! - a shutdown the guest does not intercept shuts the guest's own processor
//!   down, as a triple fault in its guest would on a machine of its own.
//!
//! A few exits need a closer look to say whose they are at all, and the
//! closer look is taken here too: a register access goes to the guest exactly
//! where the guest's own permission map asks for it, and a `VMMCALL` carrying
//! this hypervisor's own selector is this hypervisor's whatever the guest
//! intercepts.

use idle::Breaks;
use inject::Pending;
use partition::Partition;
use processor::CpuidResult;
use svm::{
    ExitCode,
    exit::IoAccess,
    permissions::{IoRange, IoWidth, MsrAccess, msrpm_position},
};
use vcpu::{AuxiliarySlot, Vcpu};
use x86_64::registers::{model_specific::EferFlags, rflags::RFlags};

use crate::{
    Nested, NestedError,
    events::{Decision, Request, Virtualized},
    permissions::intercepts,
    route::Routed,
    svm_insn::read,
};

/// Whose an exit of the guest's guest is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Owed {
    /// The guest's: it asked to be told of it.
    Guest,
    /// This hypervisor's, which answers it so.
    Here(Answer),
    /// Nobody's: no block this hypervisor builds should have taken it.
    Nobody,
}

/// How this hypervisor answers an exit of the guest's guest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    /// Nothing: the exit is answered by having happened.
    Nothing,
    /// `CPUID`, answered as the guest is answered.
    Cpuid,
    /// `CPUID` the guest asked for, answered as the guest answered it before.
    Recalled(CpuidResult),
    /// A model-specific register access, answered as described above.
    Msr,
    /// A physical port access the guest's original map did not intercept.
    Io,
    /// `VMMCALL`, which may be one of this hypervisor's own hypercalls.
    Hypercall,
    /// `HLT`.
    Halt,
    /// `MONITOR` or `MONITORX`, which the guest did not ask to be told of.
    Monitor,
    /// `MWAIT` or `MWAITX`, with what the guest asked to be told of: which of
    /// the two exits goes to it is decided by the monitor this hypervisor
    /// keeps, which only the caller holds.
    Wait(AskedWaits),
    /// One of the extension's instructions, carried out against the guest's
    /// guest.
    Instruction,
    /// A nested page fault, answered as the guest's own are: the guest's
    /// guest runs on the guest's memory.
    PageFault,
    /// A shutdown, which shuts the guest's processor down.
    Shutdown,
    /// A move to or from `CR8`, the guest's own task priority: to it where
    /// `write` says so.
    TaskPriority {
        /// Whether the move writes the register.
        write: bool,
    },
    /// A write of `CR3` the guest did not ask to be told of, intercepted so
    /// that the address space the guest's guest loads is seen, and performed as
    /// the processor would have.
    AddressSpace,
    /// A `#DB` exception intercepted while L0 hardware-breakpoint kprobes are
    /// armed; L0 checks its slots first and reflects/injects any guest debug
    /// condition afterwards.
    KprobeDebug,
    /// A `MOV DR0..=DR7` read or write intercepted while L0 hardware-breakpoint
    /// kprobes are armed.
    KprobeDr {
        /// Debug register index (`0..=7`).
        register: u8,
        /// Whether the move writes the debug register.
        write: bool,
    },
    /// This hypervisor's window opened: the guest's guest can be interrupted.
    Window,
}

/// Which of the two exits of a wait the guest asked to be told of.
///
/// The processor checks the conditional one first, and gives it for a wait
/// that would have waited — a monitor armed and nothing stored to its line —
/// and the unconditional one for any other. Neither is the processor's to give
/// here, because the guest's guest's `MONITOR` arms nothing in it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AskedWaits {
    /// Whether the guest asked for the exit of a wait that would wait.
    pub armed: bool,
    /// Whether it asked for the exit of every wait.
    pub unconditional: bool,
}

impl Nested {
    /// Whose the exit of the guest's guest in `slot`, routed `routed`, is.
    ///
    /// # Errors
    ///
    /// [`NestedError`] if the guest's permission map could not be read.
    pub fn answer(
        &self,
        vcpu: &Vcpu,
        partition: &Partition,
        slot: AuxiliarySlot,
        routed: Routed,
    ) -> Result<Owed, NestedError> {
        let held = self.slots.slot(slot);
        let reflects = |code| held.route().reflects(code);
        let answer = match routed {
            Routed::Reflect if vcpu.control().exit_code == ExitCode::CPUID => {
                match self.recalled(vcpu, slot) {
                    Some(recalled) => Answer::Recalled(recalled),
                    None => return Ok(Owed::Guest),
                }
            }
            Routed::Reflect => return Ok(Owed::Guest),
            Routed::Handle(ExitCode::INTR | ExitCode::NMI) => Answer::Nothing,
            Routed::Handle(ExitCode::CPUID) => Answer::Cpuid,
            Routed::Handle(ExitCode::SHUTDOWN) => Answer::Shutdown,
            Routed::Handle(ExitCode::MONITOR) => Answer::Monitor,
            Routed::Decide(ExitCode::NPF) => Answer::PageFault,
            Routed::Decide(ExitCode::MSR) if self.msr_reflects(vcpu, partition, slot)? => {
                return Ok(Owed::Guest);
            }
            Routed::Decide(ExitCode::MSR) => Answer::Msr,
            Routed::Decide(ExitCode::IOIO) if self.io_reflects(vcpu, partition, slot)? => {
                return Ok(Owed::Guest);
            }
            Routed::Decide(ExitCode::IOIO) => Answer::Io,
            // Before the guest's own intercept is consulted: a call carrying
            // this hypervisor's selector is made to this hypervisor from
            // whichever level issued it, and the guest asking for the
            // instruction is asking for its own calls, which carry no such
            // word. Every other `VMMCALL` is decided below exactly as before.
            Routed::Decide(ExitCode::VMMCALL) if hypercall::claims(vcpu.save().rax) => {
                Answer::Hypercall
            }
            // Before the guest's own intercept, which may be armed beside the
            // window: the window opening says nothing about whether the guest's
            // own request would be taken, and if it would, the processor exits
            // for it again once the request is back in the block.
            Routed::Decide(ExitCode::VINTR) if held.window() => Answer::Window,
            // Before the guest's own intercept: which of its two exits it is
            // given, if either, turns on a monitor the processor never saw.
            Routed::Decide(ExitCode::MWAIT) => Answer::Wait(AskedWaits {
                armed: reflects(ExitCode::MWAIT_ARMED),
                unconditional: reflects(ExitCode::MWAIT),
            }),
            // Before the guest's own intercept: while L0 hardware-breakpoint
            // kprobes are armed, L0 inspects `#DB` and `MOV DR0..=DR7` first so
            // L1 never sees L0's breakpoint hits or addresses.
            Routed::Decide(code) if self.kprobe.active && code == DEBUG_EXCEPTION => {
                Answer::KprobeDebug
            }
            Routed::Decide(code) if self.kprobe.active && kprobe_dr(code).is_some() => {
                match kprobe_dr(code) {
                    Some((register, write)) => Answer::KprobeDr { register, write },
                    None => return Ok(Owed::Nobody),
                }
            }
            Routed::Decide(code) if reflects(code) => return Ok(Owed::Guest),
            // The return this hypervisor intercepted, which it has let
            // through once and goes on to execute.
            Routed::Decide(ExitCode::IRET) if held.nmi_blocked() => Answer::Nothing,
            Routed::Decide(CR3_WRITE) => Answer::AddressSpace,
            Routed::Decide(CR8_READ) => Answer::TaskPriority { write: false },
            Routed::Decide(CR8_WRITE) => Answer::TaskPriority { write: true },
            Routed::Decide(ExitCode::HLT) => Answer::Halt,
            Routed::Decide(ExitCode::VMMCALL) => Answer::Hypercall,
            Routed::Decide(
                ExitCode::INVLPGA
                | ExitCode::VMLOAD
                | ExitCode::VMSAVE
                | ExitCode::STGI
                | ExitCode::CLGI
                | ExitCode::SKINIT,
            ) => Answer::Instruction,
            Routed::Handle(_) | Routed::Decide(_) => return Ok(Owed::Nobody),
        };
        Ok(Owed::Here(answer))
    }

    /// Whether the guest asked to be told of the register access its guest
    /// in `slot` exited on.
    ///
    /// Not where the guest's block does not intercept register accesses at
    /// all. Where it does, a register its map cannot describe is intercepted
    /// always; one this hypervisor does not intercept for the guest exited
    /// only because the guest's map asked for it; and for the rest the guest's
    /// map is consulted as it stands, as the processor consults it.
    fn msr_reflects(
        &self,
        vcpu: &Vcpu,
        partition: &Partition,
        slot: AuxiliarySlot,
    ) -> Result<bool, NestedError> {
        let held = self.slots.slot(slot);
        if !held.route().reflects(ExitCode::MSR) {
            return Ok(false);
        }
        let msr = low(vcpu.registers().rcx);
        let access = MsrAccess::from_exit_info(vcpu.control().exit_info_1);
        let (Some(true), Some(position)) =
            (intercepts(self.l0_msrs, msr, access), msrpm_position(msr))
        else {
            return Ok(true);
        };
        let bit = match access {
            MsrAccess::Read => position.read,
            MsrAccess::Write => position.write,
        };
        let mut byte = [0];
        read(partition, held.msrpm12() + bit.byte as u64, &mut byte)?;
        Ok(byte[0] & bit.mask() != 0)
    }

    /// Checks every operand byte against the guest's original map. A guest
    /// requesting IOIO must receive the exit before any port is touched.
    fn io_reflects(
        &self,
        vcpu: &Vcpu,
        partition: &Partition,
        slot: AuxiliarySlot,
    ) -> Result<bool, NestedError> {
        let held = self.slots.slot(slot);
        if !held.route().reflects(ExitCode::IOIO) {
            return Ok(false);
        }
        let access = IoAccess::from(vcpu.control().exit_info_1);
        let width = access
            .operand_bytes()
            .and_then(IoWidth::from_bytes)
            .ok_or(NestedError::InvalidIoExit)?;
        let range = IoRange::operand(access.port(), width);
        io_intercepts(range, |offset| {
            let mut byte = [0];
            read(partition, held.iopm12() + offset as u64, &mut byte)?;
            Ok(byte[0])
        })
    }

    /// Whether a guest's guest that halted, where the guest does not
    /// intercept the halt, has a reason to run again or the guest one to be
    /// told of — every reason either level has, because the guest's processor
    /// is running that guest as far as the guest can tell, and parks for both:
    ///
    /// - something the guest is owed itself that would end its guest's run or
    ///   be delivered into it, as its next entry decides — a non-maskable
    ///   interrupt still held by the controller for the processor that sent it
    ///   among them, which that entry takes first;
    /// - an `INIT` the guest's processor was sent, which that entry answers
    ///   too, or a shutdown of the guest's processor;
    /// - an event of the guest's guest's own to be delivered;
    /// - the interrupt the guest requested for its guest, where its guest would
    ///   take it now — or, where `breaks` says a masked one ends its sleep too,
    ///   where only its guest's interrupt flag holds it off;
    /// - the non-maskable interrupt the guest posted for its guest, where the
    ///   processor keeps that guest's masking and it is not masked.
    #[must_use]
    pub fn inner_wakeable(
        &self,
        vcpu: &Vcpu,
        pending: &Pending,
        slot: AuxiliarySlot,
        breaks: Breaks,
    ) -> bool {
        let held = self.slots.slot(slot);
        let control = vcpu.control();
        let interrupts = control.interrupt_control;
        let gif = self.inner_gif(vcpu, slot);
        let request = held.request().unwrap_or_else(|| Request::of(interrupts));
        let requested = gif
            && (breaks == Breaks::Any
                || RFlags::from_bits_retain(vcpu.save().rflags).contains(RFlags::INTERRUPT_FLAG))
            && request.admitted(interrupts.virtual_tpr());
        let posted = gif
            && held.virtualized().contains(Virtualized::NMI)
            && interrupts.virtual_nmi_pending()
            && !interrupts.virtual_nmi_masked();
        matches!(
            self.decide(vcpu, pending, slot, true),
            Decision::Exit(_) | Decision::Inject(_)
        ) || vlapic::nmi_owed().unwrap_or(false)
            || !vlapic::running().unwrap_or(true)
            || pending.shutdown()
            || control.event_injection.valid()
            || held.has_interrupted()
            || requested
            || posted
    }

    /// The extended feature register the guest's guest reads, given the one
    /// it runs with — its own enable bit in place of the one the processor
    /// insists on — or `None` while the guest itself runs.
    #[must_use]
    pub fn inner_efer(&self, running: u64) -> Option<u64> {
        let slot = self.inner()?;
        Some(if self.slots.slot(slot).svme() {
            running | SVME
        } else {
            running & !SVME
        })
    }

    /// Records the enable bit of the guest's guest's write of its extended
    /// feature register, and answers whether the guest's guest is the one
    /// running.
    ///
    /// Clearing the bit while running as a guest is something no processor
    /// defines; what is kept is what the guest's guest reads back, and its
    /// own instructions of the extension are invalid opcodes while it is
    /// clear.
    pub fn write_inner_efer(&mut self, value: u64) -> bool {
        let Some(slot) = self.inner() else {
            return false;
        };
        self.slots.slot_mut(slot).set_svme(value & SVME != 0);
        true
    }
}

/// Reads at most the two bitmap bytes a scalar operand can overlap.
fn io_intercepts(
    range: IoRange,
    mut read_byte: impl FnMut(usize) -> Result<u8, NestedError>,
) -> Result<bool, NestedError> {
    let mut previous = None;
    let mut byte = 0;
    for position in range.positions() {
        if previous != Some(position.byte) {
            byte = read_byte(position.byte)?;
            previous = Some(position.byte);
        }
        if byte & position.mask() != 0 {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The exit code of `#DB` (exception vector 1).
const DEBUG_EXCEPTION: ExitCode = match ExitCode::exception(descriptors::Vector::DEBUG) {
    Some(code) => code,
    None => panic!("DEBUG is an exception vector"),
};

/// Decodes a `MOV DR0..=DR7` read or write exit code into `(register, write)`.
const fn kprobe_dr(code: ExitCode) -> Option<(u8, bool)> {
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

/// The low half of a register, which is the whole of a register index.
fn low(value: u64) -> u32 {
    let [a, b, c, d, ..] = value.to_le_bytes();
    u32::from_le_bytes([a, b, c, d])
}

/// The extended feature register's enable bit for the extension.
const SVME: u64 = EferFlags::SECURE_VIRTUAL_MACHINE_ENABLE.bits();

/// The exit of a write of the page-table base register.
const CR3_WRITE: ExitCode = ExitCode::write_control_register(3);

/// The exit of a read of the task-priority control register.
const CR8_READ: ExitCode = ExitCode::read_control_register(TASK_PRIORITY);

/// The exit of a write of it.
const CR8_WRITE: ExitCode = ExitCode::write_control_register(TASK_PRIORITY);

/// The task-priority control register's number.
const TASK_PRIORITY: u8 = 8;

#[cfg(test)]
mod tests {
    //! IOIO routing consults original guest permissions at every operand lane.

    use svm::permissions::{IoMap, IoRange, IoWidth};

    use super::{NestedError, io_intercepts};

    #[test]
    fn every_operand_lane_can_request_reflection() {
        for port in [0, 7, 0x8000, 0xfffe, 0xffff] {
            for width in [IoWidth::Byte, IoWidth::Word, IoWidth::Dword] {
                let operand = IoRange::operand(port, width);
                for position in operand.positions() {
                    let mut original = IoMap::new();
                    original.bytes_mut()[position.byte] |= position.mask();
                    assert!(io_intercepts(operand, |offset| Ok(original.bytes()[offset])).unwrap());
                }
            }
        }
    }

    #[test]
    fn l0_permissions_do_not_become_l1_intent() {
        let operand = IoRange::operand(0xcd7, IoWidth::Dword);
        let mut required = IoMap::new();
        required.intercept(operand);
        let original = IoMap::new();
        let mut composite = original.clone();
        composite.union(&required);
        assert!(composite.intercepts(operand));
        assert!(!io_intercepts(operand, |offset| Ok(original.bytes()[offset])).unwrap());
    }

    #[test]
    fn overflow_bits_are_read_once_and_never_wrap_to_port_zero() {
        let operand = IoRange::operand(0xffff, IoWidth::Dword);
        let mut offsets = [usize::MAX; 2];
        let mut count = 0;
        assert!(
            !io_intercepts(operand, |offset| {
                offsets[count] = offset;
                count += 1;
                Ok(0)
            })
            .unwrap()
        );
        assert_eq!(count, 2);
        assert_eq!(offsets, [0x1fff, 0x2000]);
    }

    #[test]
    fn unreadable_l1_permissions_never_authorize_physical_io() {
        let result = io_intercepts(IoRange::operand(0xcd7, IoWidth::Word), |_| {
            Err(NestedError::Uncomposed)
        });
        assert!(matches!(result, Err(NestedError::Uncomposed)));
    }
}
