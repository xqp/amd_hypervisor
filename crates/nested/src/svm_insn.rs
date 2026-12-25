//! The extension's instructions, executed by the guest.
//!
//! What the guest runs as a hypervisor is the instructions of the extension,
//! and each of them reaches here when the processor cannot run it for the
//! guest: because the guest has not enabled the extension, which makes every
//! one of them an invalid opcode, or because the processor has no way to run it
//! on the guest's behalf, which leaves it to be performed here exactly as the
//! processor would perform it.
//!
//! # The faults come first
//!
//! Each instruction checks the same things before it does anything, in the
//! architecture's order: the extension must be enabled and the processor in
//! protected mode, or it is an invalid opcode; an operand naming a control
//! block must be page aligned and inside the physical address width, or it is a
//! general protection fault. The privilege check that comes between them is
//! the processor's, which raises it before it ever exits.
//!
//! # The global interrupt flag lives in one of two places
//!
//! Where the guest's own block has a virtual global interrupt flag, that bit is
//! the guest's flag: the processor holds the guest's virtual interrupts while
//! it is clear, and `STGI` and `CLGI` set and clear it without an exit once the
//! guest has enabled the extension. Where the block has none, the flag is kept
//! in [`VirtualSvm`](crate::virtual_svm::VirtualSvm) and both instructions are
//! performed here. Either way [`Nested::gif`] is the one answer to what the
//! guest's flag is.
//!
//! # What an operand names is the guest's memory
//!
//! An address in the accumulator is one the guest calls physical, and it is
//! only ever reached through the nested tables, the way the guest's own access
//! would reach it. Where that is not ordinary memory — the hypervisor's own,
//! which the guest sees as zeroes, a device this hypervisor answers for, or
//! nothing at all — a read finds zeroes and a write is dropped. That is what
//! the guest's own access finds in the hypervisor's memory, and the closest a
//! control block can come to what a device or a hole would answer.

use core::mem::offset_of;

use descriptors::Vector;
use memory::{Access, Composed, MemoryError, Written};
use partition::Partition;
use svm::{
    CleanBits, Event, SaveArea, Vmcb,
    exit::NestedPageFault,
    intercept::TlbControl,
    save::{VMLOAD_SET, copy_vmload_set},
};
use vcpu::{AuxiliarySlot, BlockId, Vcpu};
use x86_64::{PhysAddr, registers::control::Cr0Flags};

use crate::{Nested, NestedError, events::Request};

/// One of the extension's instructions, as the guest executed it, with the
/// operands it named.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Instruction {
    /// `VMLOAD` of the control block at this guest physical address.
    Vmload(u64),
    /// `VMSAVE` into the control block at this guest physical address.
    Vmsave(u64),
    /// `STGI`, which sets the global interrupt flag.
    Stgi,
    /// `CLGI`, which clears it.
    Clgi,
    /// `VMRUN` of the control block at a guest physical address.
    Vmrun {
        /// The control block's address.
        address: u64,
        /// Where the guest resumes once its guest exits to it.
        next_rip: u64,
        /// Whether the guest is past the firmware's hand-over of the machine,
        /// before which no guest of the guest's is entered.
        handed: bool,
    },
    /// `INVLPGA`, invalidating the translations of one linear address in one
    /// of the guest's address spaces.
    Invlpga {
        /// The linear address.
        address: u64,
        /// The guest's identifier for the address space.
        asid: u32,
    },
    /// `SKINIT`, the measured launch.
    Skinit,
}

/// What became of one of the extension's instructions.
#[must_use]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Performed {
    /// It completed, and the guest resumes after it.
    Completed,
    /// It entered the guest's guest: the guest resumes after it only once its
    /// guest exits to it.
    Entered,
    /// It raised this exception instead, which the guest takes at the
    /// instruction.
    Raised(Event),
}

impl Nested {
    /// Performs one of the extension's instructions the guest executed, on
    /// `vcpu`, whose own block is the guest's.
    ///
    /// # Errors
    ///
    /// [`NestedError::Memory`] or [`NestedError::Partition`] if the guest's
    /// memory could not be reached for a reason other than what the guest named
    /// not being ordinary memory — which is not the guest's to be told about,
    /// because nothing it did caused it.
    pub fn execute(
        &mut self,
        vcpu: &mut Vcpu,
        partition: &Partition,
        instruction: Instruction,
    ) -> Result<Performed, NestedError> {
        if let Some(slot) = self.inner() {
            return self.execute_inner(vcpu, partition, slot, instruction);
        }
        // Never offered, so an invalid opcode whatever else holds — as it is on
        // a processor that does not have it.
        if instruction == Instruction::Skinit {
            return Ok(Performed::Raised(invalid_opcode()));
        }
        if let Some(refused) = self.unusable(vcpu) {
            return Ok(Performed::Raised(refused));
        }
        match instruction {
            Instruction::Vmload(address) => {
                let block = match control_block(address) {
                    Ok(block) => block,
                    Err(fault) => return Ok(Performed::Raised(fault)),
                };
                vmload(vcpu, partition, block)?;
            }
            Instruction::Vmsave(address) => {
                let block = match control_block(address) {
                    Ok(block) => block,
                    Err(fault) => return Ok(Performed::Raised(fault)),
                };
                vmsave(vcpu, partition, block)?;
            }
            Instruction::Vmrun {
                address,
                next_rip,
                handed,
            } => {
                return self.vmrun(vcpu, partition, address, next_rip, handed);
            }
            Instruction::Stgi => self.set_gif(vcpu, true),
            Instruction::Clgi => self.set_gif(vcpu, false),
            // An identifier the guest was never told of tags nothing, so there
            // is nothing to invalidate. Where the guest runs a guest in it
            // with nested paging of its own, the instruction is also a point
            // at which the guest may rely on its edits to that guest's tables.
            Instruction::Invlpga { address, asid } => {
                if let Some(asid) = self.asids.invalidated(asid) {
                    vcpu.invalidate_page(address, asid);
                }
                self.flush_asid(partition, asid)?;
            }
            Instruction::Skinit => return Ok(Performed::Raised(invalid_opcode())),
        }
        Ok(Performed::Completed)
    }

    /// Performs one of the extension's instructions the guest's guest in
    /// `slot` executed and the guest left to it.
    ///
    /// On a machine of the guest's own those would reach the machine, which a
    /// guest's guest must never do, so each is carried out the one way that
    /// keeps it inside the guest's guest: `VMLOAD` and `VMSAVE` as the
    /// processor's own virtualization of them would, on the guest's memory —
    /// which is its guest's, through the guest's tables for it where the
    /// guest gives it nested paging — and the registers both levels share;
    /// `STGI` and `CLGI` on a global interrupt flag of the guest's guest's
    /// own, which holds back the interrupt the guest requests for it;
    /// `INVLPGA` as a discard of every translation of the guest's guest,
    /// which is all an invalidation it names can reach. Each is an invalid
    /// opcode where the guest's guest has not enabled the extension or is
    /// outside protected mode, and the measured launch always is.
    fn execute_inner(
        &mut self,
        vcpu: &mut Vcpu,
        partition: &Partition,
        slot: AuxiliarySlot,
        instruction: Instruction,
    ) -> Result<Performed, NestedError> {
        let protected =
            Cr0Flags::from_bits_retain(vcpu.save().cr0).contains(Cr0Flags::PROTECTED_MODE_ENABLE);
        if !self.slots.slot(slot).svme() || !protected {
            return Ok(Performed::Raised(invalid_opcode()));
        }
        match instruction {
            Instruction::Vmload(address) | Instruction::Vmsave(address) => {
                let block = match control_block(address) {
                    Ok(block) => block,
                    Err(fault) => return Ok(Performed::Raised(fault)),
                };
                let load = matches!(instruction, Instruction::Vmload(_));
                match (self.reached(partition, slot, block, load)?, load) {
                    (Some(block), true) => vmload(vcpu, partition, block)?,
                    (Some(block), false) => vmsave(vcpu, partition, block)?,
                    // Nothing there, as for an operand that is not ordinary
                    // memory: a load finds zeroes and a save is dropped.
                    (None, true) => copy_vmload_set(&SaveArea::zeroed(), vcpu.primary_save_mut()),
                    (None, false) => {}
                }
            }
            Instruction::Stgi => self.set_inner_gif(vcpu, slot, true),
            Instruction::Clgi => self.set_inner_gif(vcpu, slot, false),
            Instruction::Invlpga { .. } => {
                vcpu.flush_block(self.slots.slot(slot).block(), TlbControl::FlushGuest);
            }
            // A `VMRUN` of the guest's guest is always the guest's to answer:
            // no block runs without intercepting it. The measured launch is
            // never offered.
            Instruction::Vmrun { .. } | Instruction::Skinit => {
                return Ok(Performed::Raised(invalid_opcode()));
            }
        }
        Ok(Performed::Completed)
    }

    /// Where in the guest's memory the control block its guest in `slot`
    /// named at `block` is: the same address, unless the guest gives its guest
    /// nested paging, whose tables translate it — `None` where they refuse
    /// the access, for a load where `load` says so and a save otherwise.
    ///
    /// # Errors
    ///
    /// [`NestedError::Memory`] if the guest's memory could not be asked about.
    fn reached(
        &self,
        partition: &Partition,
        slot: AuxiliarySlot,
        block: PhysAddr,
        load: bool,
    ) -> Result<Option<PhysAddr>, NestedError> {
        let Some(tables) = self.tables(slot) else {
            return Ok(Some(block));
        };
        let access = if load { Access::Read } else { Access::Write };
        let translated = partition
            .with_physical(|guest| Composed::new(guest, tables).translate(block, access, true));
        match translated {
            Ok((there, _)) => Ok(Some(there)),
            Err(MemoryError::NestedRefused { .. }) => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    /// Sets or clears the global interrupt flag of the guest's guest in
    /// `slot`.
    ///
    /// The processor delivers the interrupt and the non-maskable interrupt the
    /// guest requests for its guest whatever that flag says, so while it is
    /// clear both are held back out of the block, and put back when it is set.
    /// Where this hypervisor's window has the block's virtual interrupt the
    /// request is held already, and goes back when the window closes.
    fn set_inner_gif(&mut self, vcpu: &mut Vcpu, slot: AuxiliarySlot, gif: bool) {
        let held = self.slots.slot_mut(slot);
        if held.gif() == gif {
            return;
        }
        let interrupts = vcpu.control().interrupt_control;
        let mut written = interrupts;
        if gif {
            if held.set_gif() {
                written = written.with_virtual_nmi_pending(true);
            }
        } else {
            held.clear_gif(interrupts.virtual_nmi_pending());
            written = written.with_virtual_nmi_pending(false);
        }
        if !held.window() {
            if gif {
                if let Some(request) = held.request() {
                    held.set_request(None);
                    written = request.put(written);
                }
            } else {
                held.set_request(Some(Request::of(interrupts)));
                written = written.with_virtual_irq_pending(false);
            }
        }
        if written != interrupts {
            vcpu.control_mut().interrupt_control = written;
            vcpu.soil(CleanBits::INTERRUPT);
        }
    }

    /// The guest's global interrupt flag.
    #[must_use]
    pub fn gif(&self, vcpu: &Vcpu) -> bool {
        let interrupts = vcpu.primary_control().interrupt_control;
        if interrupts.virtual_gif_enable() {
            interrupts.virtual_gif()
        } else {
            self.svm.gif()
        }
    }

    /// Sets or clears the guest's global interrupt flag, wherever it is kept.
    ///
    /// Nothing the flag was holding back is delivered here: whatever the guest
    /// is owed is decided at its next entry, which is where the flag is
    /// consulted.
    ///
    /// Where the flag is kept here, the processor delivers the guest's
    /// breakpoints whatever it says, so debug exceptions are intercepted
    /// while it is clear, for the ones breakpoints raised to be discarded.
    pub(crate) fn set_gif(&mut self, vcpu: &mut Vcpu, gif: bool) {
        let interrupts = vcpu.primary_control().interrupt_control;
        if !interrupts.virtual_gif_enable() {
            self.svm.set_gif(gif);
            let control = vcpu.primary_control_mut();
            let exceptions = if gif && !self.kprobe.active {
                control.intercept_exceptions.without(Vector::DEBUG)
            } else {
                control.intercept_exceptions.with(Vector::DEBUG)
            };
            if exceptions != control.intercept_exceptions {
                control.intercept_exceptions = exceptions;
                vcpu.soil_block(BlockId::Primary, CleanBits::INTERCEPTS);
            }
            return;
        }
        if interrupts.virtual_gif() == gif {
            return;
        }
        vcpu.primary_control_mut().interrupt_control = interrupts.with_virtual_gif(gif);
        vcpu.soil_block(BlockId::Primary, CleanBits::INTERRUPT);
    }

    /// Whether the processor runs the guest's `VMLOAD` and `VMSAVE` itself,
    /// without an exit.
    ///
    /// Where it does, an operand that is not ordinary memory comes back as a
    /// nested page fault on the guest's own block rather than as the
    /// instruction, and [`Nested::unreached`] is what answers it.
    #[must_use]
    pub fn runs_vmload(&self, vcpu: &Vcpu) -> bool {
        self.svm.enabled()
            && vcpu
                .primary_control()
                .virtualization_control
                .vmsave_vmload()
    }

    /// Completes a `VMLOAD` or `VMSAVE` the processor ran for the guest whose
    /// operand turned out not to be ordinary memory.
    ///
    /// The same answer an emulated one gets: a load finds zeroes, and a save is
    /// dropped.
    pub fn unreached(&self, vcpu: &mut Vcpu, load: bool) -> Performed {
        if load {
            copy_vmload_set(&SaveArea::zeroed(), vcpu.primary_save_mut());
        }
        Performed::Completed
    }

    /// The exception an instruction of the extension raises before anything
    /// else, if it raises one: the invalid opcode of an extension the guest has
    /// not enabled, or of a processor outside protected mode.
    fn unusable(&self, vcpu: &Vcpu) -> Option<Event> {
        let protected = Cr0Flags::from_bits_retain(vcpu.primary_save().cr0)
            .contains(Cr0Flags::PROTECTED_MODE_ENABLE);
        (!self.svm.enabled() || !protected).then(invalid_opcode)
    }
}

/// The invalid-opcode exception.
const fn invalid_opcode() -> Event {
    Event::exception(Vector::INVALID_OPCODE)
}

/// The control block an operand names, or the general protection fault an
/// operand the architecture refuses earns: one not page aligned, or beyond the
/// physical address width.
pub(crate) fn control_block(address: u64) -> Result<PhysAddr, Event> {
    let width = processor::physical_address_bits();
    if !address.is_multiple_of(PAGE) || address >> width != 0 {
        return Err(Event::exception_with_code(Vector::GENERAL_PROTECTION, 0));
    }
    Ok(PhysAddr::new_truncate(address))
}

/// Loads the guest's own block's share of the state `VMLOAD` carries from the
/// control block at `block`.
///
/// Into the guest's own block, whatever is running: that block is where the
/// world switch loads the processor's copies of these registers from before
/// every entry, so it is where the guest's live values are kept.
fn vmload(vcpu: &mut Vcpu, partition: &Partition, block: PhysAddr) -> Result<(), NestedError> {
    let mut image = SaveArea::zeroed();
    for run in VMLOAD_SET {
        read(
            partition,
            block + saved(run.start),
            &mut image.as_bytes_mut()[run],
        )?;
    }
    copy_vmload_set(&image, vcpu.primary_save_mut());
    Ok(())
}

/// Saves the guest's share of the state `VMSAVE` carries into the control
/// block at `block`, and not one byte besides.
fn vmsave(vcpu: &Vcpu, partition: &Partition, block: PhysAddr) -> Result<(), NestedError> {
    for run in VMLOAD_SET {
        write(
            partition,
            block + saved(run.start),
            &vcpu.primary_save().as_bytes()[run],
        )?;
    }
    Ok(())
}

/// Where in a control block the save area's byte `offset` is.
pub(crate) const fn saved(offset: usize) -> u64 {
    (offset_of!(Vmcb, save) + offset) as u64
}

/// Reads guest physical memory the way the guest's own access would, with
/// whatever is not ordinary memory reading as zeroes.
pub(crate) fn read(
    partition: &Partition,
    gpa: PhysAddr,
    into: &mut [u8],
) -> Result<(), NestedError> {
    described(partition, gpa, false)?;
    match partition.with_physical(|memory| memory.read(gpa, into)) {
        Ok(()) => Ok(()),
        Err(MemoryError::NonRam { .. } | MemoryError::Undescribed { .. }) => {
            into.fill(0);
            Ok(())
        }
        Err(error) => Err(error.into()),
    }
}

/// Writes guest physical memory the way the guest's own access would, with a
/// write to whatever is not ordinary memory dropped.
pub(crate) fn write(partition: &Partition, gpa: PhysAddr, from: &[u8]) -> Result<(), NestedError> {
    described(partition, gpa, true)?;
    match partition.with_physical(|memory| memory.write(gpa, from)) {
        Ok(Written::Committed | Written::Discarded)
        | Err(MemoryError::NonRam { .. } | MemoryError::Undescribed { .. }) => Ok(()),
        Err(error) => Err(error.into()),
    }
}

/// Has the nested tables describe the page `gpa` is in, as the guest's own
/// access to it would.
///
/// Memory the guest has not touched yet is described when it is first
/// touched, and an access made on the guest's behalf has to find it described
/// — or an ordinary page would read as though there were nothing there. A
/// region this hypervisor answers for is left undescribed, as it always is,
/// and so is an address beyond the machine.
pub(crate) fn described(
    partition: &Partition,
    gpa: PhysAddr,
    write: bool,
) -> Result<(), NestedError> {
    let access = NestedPageFault::new()
        .with_write(write)
        .with_final_address(true);
    partition.resolve(gpa, access)?;
    Ok(())
}

/// Bytes in a page, which is what a control block's address has to be aligned
/// to.
const PAGE: u64 = 4096;
