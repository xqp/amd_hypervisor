//! The guest's `VMRUN`.
//!
//! Everything the processor does before a guest's guest runs a single
//! instruction, in its order: the instruction's own faults, the control block
//! found in the guest's memory and read once, and every rule the block has to
//! keep, judged against the machine the guest is shown. A block that keeps
//! them all is built into the block its guest runs with, in the slot that
//! holds it, and that block is what the processor enters next.
//!
//! The guest's guest's registers are read straight into that block, and judged
//! there: a group of them the guest's clean field says is unchanged, and that
//! the block still holds as the guest's block had it, is neither read nor
//! judged again ([`crate::merge::registers`]).
//!
//! A block that breaks one gets `VMEXIT_INVALID`, which no guest's guest is
//! entered for — and so does one that asks for nested paging of the guest's
//! where the guest was not told of it, which nothing composes tables for.
//!
//! Nested paging of the guest's for its guest runs the guest's guest on the
//! tables composed for it ([`crate::tree`]), and its nested page faults are
//! answered on them ([`crate::npf`]).
//!
//! # What the exit leaves
//!
//! Of the block, its exit code and nothing else. The guest resumes as a
//! hypervisor does after any exit of its guest: after its `VMRUN`, with the
//! block's address in the accumulator, every breakpoint disabled and its global
//! interrupt flag clear. Everything else of its own state is what it was,
//! because the guest's own control block is the host state the exit restores
//! and nothing touched it.

use core::mem::offset_of;

use descriptors::Vector;
use log::trace;
use partition::Partition;
use processor::SvmFeatures;
use svm::{
    CleanBits, ControlArea, Event, ExitCode, control::CONTROL_AREA_BYTES, intercept::ErapControl,
};
use vcpu::{AuxiliarySlot, BlockId, Invalid, Vcpu};
use x86_64::{
    PhysAddr,
    registers::{control::Cr0Flags, rflags::RFlags},
};

use crate::{
    Host, Level, Nested, NestedError,
    branch::{self, Records},
    events::{Gate, Intercepted, Virtualized},
    merge::{self, Context},
    reflect::BREAKPOINTS_DISABLED,
    slot::Vmcb12,
    svm_insn::{Performed, control_block, read, write},
    validate::{self, Refusal},
};

impl Nested {
    /// Performs the guest's `VMRUN` of the control block at `address`, the
    /// guest resuming at `next_rip` once its guest exits to it and being past
    /// the firmware's hand-over where `handed` says so.
    ///
    /// # Errors
    ///
    /// [`NestedError`] if the guest's memory could not be reached for a reason
    /// other than what the guest named not being ordinary memory, or the block
    /// its guest runs with could not be selected.
    pub(crate) fn vmrun(
        &mut self,
        vcpu: &mut Vcpu,
        partition: &Partition,
        address: u64,
        next_rip: u64,
        handed: bool,
    ) -> Result<Performed, NestedError> {
        let block = match control_block(address) {
            Ok(block) => block,
            Err(fault) => return Ok(Performed::Raised(fault)),
        };
        // A guest that never said where its own state goes while its guest
        // runs has given the instruction nothing to swap through.
        if self.svm.host_save() == 0 {
            return Ok(Performed::Raised(Event::exception_with_code(
                Vector::GENERAL_PROTECTION,
                0,
            )));
        }
        // Before the block is read at all: whatever is in it, nothing is
        // entered for a guest still running on firmware's services.
        let located = if handed {
            self.located(vcpu, partition, block)?
                .ok_or(Refusal::NotMemory)
        } else {
            Err(Refusal::BeforeHandover)
        };
        let judged = match located {
            Ok((slot, vmcb12)) => {
                // Read once, whole, and judged and used as read: the guest may
                // be writing the block on another of its processors meanwhile,
                // and what is entered has to be exactly what was judged. Kept
                // here and only lent from here on, because every move of it
                // copies a kilobyte.
                let mut bytes = [0; CONTROL_AREA_BYTES];
                vmcb12.read(self.window, 0, &mut bytes)?;
                let mut control = ControlArea::from_bytes(&bytes);
                validate::mask(&mut control, self.view.features());
                let judged = self.judged(vcpu, partition, slot, vmcb12, &control)?;
                if let Ok(asid) = judged {
                    self.run(
                        vcpu,
                        partition,
                        Accepted { slot, asid },
                        &control,
                        address,
                        next_rip,
                    )?;
                }
                judged.map(|_| ())
            }
            Err(refusal) => Err(refusal),
        };
        match judged {
            Ok(()) => {
                self.census.vmrun(true);
                Ok(Performed::Entered)
            }
            Err(refusal) => {
                trace!("nested: the guest's VMRUN of {block:#x} is refused: {refusal}");
                self.census.vmrun(false);
                self.invalid(vcpu, partition, block)?;
                Ok(Performed::Completed)
            }
        }
    }

    /// The identifier the processor tags the guest's guest's translations
    /// with, for the guest's block `vmcb12` with `control` held in `slot` — or
    /// the first rule the block breaks.
    ///
    /// The block's registers are loaded into the block of the slot, which is
    /// the one selected from here on where the block keeps every rule — and
    /// the guest's own, as it was, where it breaks one.
    fn judged(
        &mut self,
        vcpu: &mut Vcpu,
        partition: &Partition,
        slot: AuxiliarySlot,
        vmcb12: Vmcb12,
        control: &ControlArea,
    ) -> Result<Result<u32, Refusal>, NestedError> {
        // The registers each read once as well, into the block that runs them,
        // where they are judged: so what is judged is what is entered there
        // too.
        let held = self.slots.slot(slot);
        let reread = held.stale(control.clean);
        vcpu.select(held.block())?;
        let loaded = merge::registers(
            &mut vcpu.block_mut().save,
            &vmcb12.view(self.window)?,
            reread,
            control.nested_paging.enabled(),
        );
        vcpu.soil(loaded);
        self.load_records(vcpu, vmcb12, control)?;
        let judged = self.judge(vcpu, partition, control, reread)?;
        if judged.is_err() {
            // What was loaded is nothing a guest's guest ran with, and is not
            // to be taken for what the guest's block held at the next entry.
            self.slots.slot_mut(slot).set_registers(CleanBits::empty());
            vcpu.select(BlockId::Primary)?;
        }
        Ok(judged)
    }

    /// Loads the guest's guest's branch records into the selected block, which
    /// is the slot's: the guest's block `vmcb12`'s where `control` enables
    /// their virtualization, and the guest's own — which its guest records
    /// into, as a machine of the guest's would have it — where it does not.
    ///
    /// Nothing where the processor keeps no records apart for either: the
    /// registers themselves are the guest's guest's then.
    fn load_records(
        &self,
        vcpu: &mut Vcpu,
        vmcb12: Vmcb12,
        control: &ControlArea,
    ) -> Result<(), NestedError> {
        if !vcpu
            .primary_control()
            .virtualization_control
            .last_branch_record()
        {
            return Ok(());
        }
        let records = if Virtualized::of(control, self.view.features())
            .contains(Virtualized::BRANCH_RECORDS)
        {
            Records::read(&vmcb12.view(self.window)?, branch::has_stack())
        } else {
            Records::of(vcpu.primary_save(), branch::has_stack())
        };
        records.load(&mut vcpu.block_mut().save);
        vcpu.soil(CleanBits::LAST_BRANCH);
        Ok(())
    }

    /// The identifier the processor tags the guest's guest's translations
    /// with, for the guest's block with `control` and the registers the
    /// selected block was loaded with — or the first rule the two break.
    ///
    /// The rules about the registers alone are judged only where `reread`
    /// names a group that has them: the rest of the registers were judged at
    /// an earlier entry, or are what the processor left at the guest's
    /// guest's last exit.
    fn judge(
        &self,
        vcpu: &Vcpu,
        partition: &Partition,
        control: &ControlArea,
        reread: CleanBits,
    ) -> Result<Result<u32, Refusal>, NestedError> {
        let save = vcpu.save();
        let paging = Cr0Flags::from_bits_retain(vcpu.primary_save().cr0).contains(Cr0Flags::PAGING);
        let judged = validate::validate(
            control,
            save,
            paging,
            self.limits,
            reread.intersects(validate::RULED),
        )
        .and_then(|()| validate::supported(control, self.view.features()));
        if let Err(refusal) = judged {
            return Ok(Err(refusal));
        }
        if let Some(table) = validate::pdpt(control, save) {
            let mut entries = [0; PDPT_BYTES];
            read(partition, table, &mut entries)?;
            let entries = core::array::from_fn(|index| {
                let mut entry = [0; 8];
                entry.copy_from_slice(&entries[index * 8..index * 8 + 8]);
                u64::from_le_bytes(entry)
            });
            if let Some(invalid) = vcpu::pdpes(entries, self.limits.physical_bits) {
                return Ok(Err(invalid.into()));
            }
        }
        // The register is the guest's own whichever level runs: neither entry
        // swaps it, and the processor checks it at its guest's entry as it is.
        // A machine refusing the read has no shadow stacks to enable.
        if let Some(invalid) = vcpu::user_shadow_stack(save, || probe::read(U_CET).unwrap_or(0)) {
            return Ok(Err(invalid.into()));
        }
        // Inside the block the guest was told of, which the rules above
        // already hold the identifier to.
        Ok(self
            .asids
            .translated(control.asid)
            .ok_or(Refusal::Invalid(Invalid::AsidTooLarge {
                asid: control.asid,
                limit: self.asids.advertised(),
            })))
    }

    /// Enters the guest's guest `accepted` describes, whose block has
    /// `control` and whose registers the selected block was loaded with:
    /// builds the rest of that block out of the guest's, and makes it the one
    /// the processor runs next.
    ///
    /// The guest's `VMRUN` is not complete until its guest exits to it, so
    /// what it resumes with then — the block's address, as named in its
    /// accumulator, the instruction after its `VMRUN`, and whether it was
    /// single-stepping the instruction — is kept, and so is whether the guest
    /// could be interrupted, in the gate that decides when an interrupt of its
    /// own may end its guest's run.
    fn run(
        &mut self,
        vcpu: &mut Vcpu,
        partition: &Partition,
        accepted: Accepted,
        control: &ControlArea,
        address: u64,
        next_rip: u64,
    ) -> Result<(), NestedError> {
        let slot = accepted.slot;
        let maps = self.maps(partition, slot, control)?;
        // With nested paging of the guest's, its guest runs on the tree
        // composed from the guest's tables, with a page-attribute table of its
        // own, loaded with its registers; without, on the guest's memory, with
        // the guest's.
        let paging = self.paging(vcpu, partition, slot, control)?;
        let (nested_cr3, pat) = match paging {
            Some(paging) => (
                partition
                    .composing()
                    .and_then(|composing| composing.root_address(paging.root))
                    .ok_or(NestedError::Uncomposed)?,
                vcpu.save().g_pat,
            ),
            None => (partition.nested_cr3(), vcpu.primary_save().g_pat),
        };
        self.flush_at_entry(partition, slot, control)?;
        let virtualized = Virtualized::of(control, self.view.features());
        let guest = vcpu.primary_save();
        let context = Context {
            tsc_offset: vcpu.primary_control().tsc_offset,
            pat,
            spec_ctrl: guest.spec_ctrl,
            nested_cr3,
            asid: accepted.asid,
            maps,
            invlpgb: self.invlpgb,
            shadow_stack: paging.is_some_and(|paging| paging.tables.shadow_stack),
            tlbsync: self.view.features().contains(SvmFeatures::INVLPGB_TLBSYNC),
            pause_filter: self
                .view
                .features()
                .intersection(SvmFeatures::PAUSE_FILTER | SvmFeatures::PAUSE_FILTER_THRESHOLD),
            clear_rap: self.clear_rap,
            address_spaces: self.address_spaces,
            kprobe: self.kprobe.active,
            virtualized,
            branch_records: vcpu
                .primary_control()
                .virtualization_control
                .last_branch_record(),
        };
        let guest_rflags = guest.rflags;
        let interruptible = RFlags::from_bits_retain(guest_rflags).contains(RFlags::INTERRUPT_FLAG);
        let block = self.slots.slot(slot).block();
        let merged = merge::merge(vcpu.block_mut(), control, &context);
        // A block the processor would refuse is this hypervisor's mistake, never
        // the guest's: everything the guest wrote was judged above. Named here,
        // where the rule it breaks is known, rather than by the processor's
        // refusal, which names nothing.
        if cfg!(debug_assertions)
            && let Some(invalid) = vcpu.validate()
        {
            return Err(NestedError::Built(invalid));
        }
        vcpu.soil(merged.soiled);
        vcpu.flush_block(block, merged.flush);
        self.learn(vcpu, slot, control);
        let gate = Gate::of(
            control.interrupt_control.intercept_interrupt_masking(),
            interruptible,
        );
        let held = self.slots.slot_mut(slot);
        held.set_registers(merge::REGISTERS);
        held.set_route(merged.route);
        held.begin(
            control.event_injection,
            gate,
            Intercepted::of(control.intercept_1),
            virtualized,
        );
        // The guest's intercepts were composed afresh, without the return
        // this hypervisor may still be waiting for from the guest's guest.
        self.watch_iret(vcpu, slot);
        // Spent: the guest has run since its guest last exited to it.
        let own = vcpu.primary_control_mut();
        own.erap_control = own.erap_control.difference(ErapControl::CLEAR_RAP);
        self.host = Host {
            vmcb12: address,
            next_rip,
            stepped: RFlags::from_bits_retain(guest_rflags).contains(RFlags::TRAP_FLAG),
        };
        // The guest ran up to its `VMRUN`, which may have changed what its
        // controller holds back without anything counting it.
        self.quiet.set(None);
        self.level = Level::Inner(slot);
        self.transfers = self.transfers.wrapping_add(1);
        Ok(())
    }

    /// The slot the guest's guest with the control block at `gpa` is run in,
    /// which holds where the block is from here on — or `None` where `gpa` is
    /// not ordinary memory of the guest's, which takes no slot.
    ///
    /// Looked up again only where the slot's answer can no longer be believed.
    fn located(
        &mut self,
        vcpu: &mut Vcpu,
        partition: &Partition,
        gpa: PhysAddr,
    ) -> Result<Option<(AuxiliarySlot, Vmcb12)>, NestedError> {
        let held = self
            .slots
            .holding(gpa)
            .and_then(|slot| self.slots.slot(slot).vmcb12())
            .filter(|held| held.current(partition));
        let vmcb12 = match held {
            Some(held) => held,
            None => match Vmcb12::find(partition, gpa)? {
                Some(found) => found,
                None => return Ok(None),
            },
        };
        let slot = self.slots.take(vcpu, partition, gpa);
        self.slots.slot_mut(slot).hold(vmcb12);
        Ok(Some((slot, vmcb12)))
    }

    /// Ends the guest's `VMRUN` of the block at `block` the way a refused
    /// entry ends: with `VMEXIT_INVALID` in the block's exit code and the guest
    /// resuming as a hypervisor does after an exit of its guest.
    ///
    /// The instruction pointer is the caller's to move past the instruction,
    /// as for any instruction that completed.
    fn invalid(
        &mut self,
        vcpu: &mut Vcpu,
        partition: &Partition,
        block: PhysAddr,
    ) -> Result<(), NestedError> {
        // Through the guest's own view of its memory, so that a block it could
        // not have written is not written either.
        write(
            partition,
            block + EXIT_CODE,
            &ExitCode::INVALID.bits().to_le_bytes(),
        )?;
        let save = vcpu.primary_save_mut();
        save.rax = block.as_u64();
        save.dr7 = BREAKPOINTS_DISABLED;
        vcpu.soil_block(BlockId::Primary, CleanBits::DEBUG_REGISTERS);
        self.set_gif(vcpu, false);
        Ok(())
    }
}

/// Where a control block of the guest's that keeps every rule is run.
#[derive(Clone, Copy)]
struct Accepted {
    /// The slot its guest is run in.
    slot: AuxiliarySlot,
    /// The processor's identifier for the one the block names.
    asid: u32,
}

/// Where in a control block its exit code is.
const EXIT_CODE: u64 = offset_of!(ControlArea, exit_code) as u64;

/// Bytes in the four page-directory-pointer entries.
const PDPT_BYTES: usize = 32;

/// The user control-flow enforcement register.
const U_CET: u32 = 0x6A0;
