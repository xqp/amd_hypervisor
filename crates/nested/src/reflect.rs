//! Handing an exit of the guest's guest to the guest.
//!
//! On a machine of the guest's own, an exit of its guest ends the guest's
//! `VMRUN`: the processor writes what the guest's guest was doing and why it
//! stopped into the guest's block, and the guest resumes after its `VMRUN` as
//! though the instruction had just completed. Here the processor wrote all of
//! that into the block this hypervisor ran the guest's guest with, so it is
//! carried across: into the guest's block, the fields the processor writes on
//! an exit and nothing else; into the guest's own block, the little an exit
//! changes of the guest — which is little, because the guest's own block is
//! exactly the state its `VMRUN` left, untouched while its guest ran.
//!
//! # What the guest finds of itself
//!
//! It resumes after its `VMRUN`, with the address of the block it ran in the
//! accumulator, every breakpoint disabled, its global interrupt flag clear and
//! no interrupt shadow or resume flag left over from the instruction — and
//! owed a single step's debug exception after it, where it was stepping the
//! instruction. The fault address and
//! the debug status are its guest's, as a machine of its own leaves them, and
//! so are the speculation controls and — without nested paging for its guest —
//! the page-attribute table, which are registers both levels share there. Its
//! general-purpose registers and the registers `VMLOAD` carries already hold
//! its guest's, which is what the processor leaves a hypervisor with.
//!
//! With nested paging for its guest the page-attribute table is its guest's
//! own, which goes back into the guest's block as the processor writes it
//! there, and the guest's own is left as it was.
//!
//! Its guest's branch records go back the way [`crate::branch`] holds them:
//! into the guest's block where the guest gave its guest records of its own,
//! with the stack — which the processor does not put back — left to the guest
//! as its guest ended it; and into the guest's own registers where it did not,
//! which its guest recorded into.

use partition::Partition;
use svm::{CleanBits, ControlArea, Event, ExitCode, intercept::ErapControl};
use vcpu::{AuxiliarySlot, BlockId, Vcpu};
use x86_64::registers::{debug::Dr6Flags, model_specific::EferFlags, rflags::RFlags};

use crate::{
    Level, Nested, NestedError,
    branch::{self, Records},
    events::Virtualized,
    slot::Vmcb12,
};

/// Why the guest's guest stopped, as the guest is to be told.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExitInfo {
    /// The exit code.
    pub code: ExitCode,
    /// The first exit-information field.
    pub info1: u64,
    /// The second exit-information field.
    pub info2: u64,
    /// The event whose delivery the exit interrupted, if any.
    pub interrupted: Event,
    /// The address of the instruction after the one that exited, where the
    /// exit gives one.
    pub next_rip: u64,
    /// How many instruction bytes the processor fetched, and the bytes.
    pub fetched: (u8, [u8; INSTRUCTION_BYTES]),
}

impl ExitInfo {
    /// What the processor reported in `control` for an exit it took.
    #[must_use]
    pub const fn reported(control: &ControlArea) -> Self {
        Self {
            code: control.exit_code,
            info1: control.exit_info_1,
            info2: control.exit_info_2,
            interrupted: control.exit_interrupt_info,
            next_rip: control.next_rip,
            fetched: (control.fetched_bytes, control.instruction_bytes),
        }
    }

    /// An exit the processor did not take, which this hypervisor gives the
    /// guest in its place: no next instruction and no fetched bytes, because
    /// what the block holds of either belongs to some earlier exit.
    #[must_use]
    pub const fn synthesized(code: ExitCode, info1: u64, info2: u64, interrupted: Event) -> Self {
        Self {
            code,
            info1,
            info2,
            interrupted,
            next_rip: 0,
            fetched: (0, [0; INSTRUCTION_BYTES]),
        }
    }
}

impl Nested {
    /// Ends the guest's `VMRUN` with `exit` of its guest running in `slot`,
    /// leaving the processor to run the guest next.
    ///
    /// # Errors
    ///
    /// [`NestedError`] if the guest's block could not be reached for a reason
    /// that has nothing to do with the guest, or the guest's own block could
    /// not be selected again.
    pub fn reflect(
        &mut self,
        vcpu: &mut Vcpu,
        partition: &Partition,
        slot: AuxiliarySlot,
        exit: ExitInfo,
    ) -> Result<(), NestedError> {
        if exit.code == ExitCode::CPUID {
            self.ask(vcpu, slot);
        }
        let held = self.slots.slot(slot).vmcb12();
        // Written where the guest's own write would land: a block that is no
        // longer ordinary memory of the guest's takes nothing.
        let target = match held {
            Some(held) if held.current(partition) => Some(held),
            Some(held) => Vmcb12::find(partition, held.gpa())?,
            None => None,
        };
        if let Some(vmcb12) = target {
            self.write_back(vcpu, slot, vmcb12, &exit)?;
        }
        let paged = self.slots.slot(slot).paging().is_some();
        let own_records = self
            .slots
            .slot(slot)
            .virtualized()
            .contains(Virtualized::BRANCH_RECORDS);
        self.slots.slot_mut(slot).left();
        // Shared registers still belong to the guest that just exited.
        self.resume_guest(vcpu, paged, own_records);
        vcpu.select(BlockId::Primary)?;
        self.level = Level::Guest;
        self.transfers = self.transfers.wrapping_add(1);
        Ok(())
    }

    /// Writes into the guest's block everything the processor writes on an
    /// exit, out of the block its guest ran with, and `exit`.
    ///
    /// The block is found once and written a field at a time, each with one
    /// store: the guest may be reading it meanwhile, and nothing of it the
    /// processor would leave alone is touched.
    fn write_back(
        &self,
        vcpu: &Vcpu,
        slot: AuxiliarySlot,
        vmcb12: Vmcb12,
        exit: &ExitInfo,
    ) -> Result<(), NestedError> {
        let held = self.slots.slot(slot);
        let save = vcpu.save();
        let to = vmcb12.place(self.window)?;

        to.set_es(save.es);
        to.set_cs(save.cs);
        to.set_ss(save.ss);
        to.set_ds(save.ds);
        // The descriptor tables' limits and bases, which are all of them.
        to.set_gdtr_limit(save.gdtr.limit);
        to.set_gdtr_base(save.gdtr.base);
        to.set_idtr_limit(save.idtr.limit);
        to.set_idtr_base(save.idtr.base);
        to.set_cpl(save.cpl);
        to.set_efer(if held.svme() {
            save.efer | SVME
        } else {
            save.efer & !SVME
        });
        to.set_cr4(save.cr4);
        to.set_cr3(save.cr3);
        to.set_cr0(save.cr0);
        // Strip L0's kprobe breakpoint bits when reflecting L2 back to L1 so
        // the guest hypervisor never sees L0's DR7 enables or DR6 triggers.
        to.set_dr7(save.dr7 & !self.kprobe.dr7_mask);
        to.set_dr6(save.dr6 & !u64::from(self.kprobe.l0_slots));
        to.set_rflags(save.rflags);
        to.set_rip(save.rip);
        to.set_rsp(save.rsp);
        to.set_s_cet(save.s_cet);
        to.set_ssp(save.ssp);
        to.set_isst_addr(save.isst_addr);
        to.set_rax(save.rax);
        to.set_cr2(save.cr2);
        if held.paging().is_some() {
            to.set_g_pat(save.g_pat);
        }
        if held.virtualized().contains(Virtualized::BRANCH_RECORDS) {
            Records::of(save, branch::has_stack()).store(&to);
        }

        let control = vcpu.control();
        // Of the virtual interrupt word, only what the processor writes back:
        // the task priority and whether the requested interrupt is still
        // pending — the guest's own request where it is held out of the block,
        // not whatever this hypervisor put there in its place — and the global
        // interrupt flag and non-maskable-interrupt state where the processor
        // kept them for the guest's guest. The rest stays as the guest wrote
        // it.
        let requested = held
            .request()
            .map_or(control.interrupt_control.virtual_irq_pending(), |request| {
                request.pending
            });
        let ran = control.interrupt_control;
        let mut written = to
            .view()
            .interrupt_control()
            .with_virtual_tpr(ran.virtual_tpr())
            .with_virtual_irq_pending(requested);
        if held.virtualized().contains(Virtualized::GIF) {
            written = written.with_virtual_gif(ran.virtual_gif());
        }
        if held.virtualized().contains(Virtualized::NMI) {
            written = written
                .with_virtual_nmi_pending(ran.virtual_nmi_pending() || held.parked_nmi())
                .with_virtual_nmi_masked(ran.virtual_nmi_masked());
        }
        to.set_interrupt_control(written);
        // Of the interrupt state, only the shadow.
        to.set_interrupt_state(
            to.view()
                .interrupt_state()
                .with_interrupt_shadow(control.interrupt_state.interrupt_shadow()),
        );

        to.set_exit_code(exit.code);
        to.set_exit_info_1(exit.info1);
        to.set_exit_info_2(exit.info2);
        to.set_exit_interrupt_info(exit.interrupted);
        // The event the guest injected has left its block either way: it was
        // delivered, or it is the event the exit reports.
        if let Some(injected) = held.injected() {
            to.set_event_injection(injected.with_valid(false));
        }
        to.set_next_rip(exit.next_rip);
        to.set_fetched_bytes(exit.fetched.0);
        to.set_instruction_bytes(exit.fetched.1);
        Ok(())
    }

    /// Gives the guest back the processor as its `VMRUN` completing leaves
    /// it, out of the block its guest ran with — which, where `paged` says
    /// the guest gave its guest nested paging, had a page-attribute table of
    /// its guest's own rather than the guest's — and where `own_records` says
    /// the guest gave its guest branch records of its own, which of them the
    /// guest keeps. That block must remain selected while its shared registers
    /// are copied into the primary block.
    fn resume_guest(&mut self, vcpu: &mut Vcpu, paged: bool, own_records: bool) {
        let ran = *vcpu.save();
        let records = vcpu
            .primary_control()
            .virtualization_control
            .last_branch_record()
            .then(|| Records::of(&ran, branch::has_stack()));
        let to = vcpu.primary_save_mut();
        to.rip = self.host.next_rip;
        to.rax = self.host.vmcb12;
        to.dr7 = BREAKPOINTS_DISABLED;
        to.dr6 = if self.host.stepped {
            ran.dr6 | Dr6Flags::STEP.bits()
        } else {
            ran.dr6
        };
        to.cr2 = ran.cr2;
        to.spec_ctrl = ran.spec_ctrl;
        to.rflags &= !RFlags::RESUME_FLAG.bits();
        let pat = !paged && to.g_pat != ran.g_pat;
        if pat {
            to.g_pat = ran.g_pat;
        }
        if let Some(records) = records {
            if own_records {
                records.leave(to);
            } else {
                records.load(to);
            }
        }
        let control = vcpu.primary_control_mut();
        control.interrupt_state = control.interrupt_state.with_interrupt_shadow(false);
        if self.clear_rap {
            control.erap_control = ErapControl::CLEAR_RAP;
        }
        let mut soiled = CleanBits::DEBUG_REGISTERS | CleanBits::FAULT_ADDRESS;
        if pat {
            soiled |= CleanBits::NESTED_PAGING;
        }
        if records.is_some() {
            soiled |= CleanBits::LAST_BRANCH;
        }
        vcpu.soil_block(BlockId::Primary, soiled);
        self.set_gif(vcpu, false);
    }
}

/// How many instruction bytes a control block has room for.
const INSTRUCTION_BYTES: usize = 15;

/// The extended feature register's enable bit for the extension.
const SVME: u64 = EferFlags::SECURE_VIRTUAL_MACHINE_ENABLE.bits();

/// The debug control register with every breakpoint disabled, which is what
/// an exit leaves a hypervisor with.
pub(crate) const BREAKPOINTS_DISABLED: u64 = 0x400;
