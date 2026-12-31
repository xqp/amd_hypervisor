//! One virtual processor: the control block that describes it, the registers
//! the hardware leaves to us, and the loop that runs it.
//!
//! # The loop, and what it deliberately does not do
//!
//! [`Vcpu::run`] enters the guest, and when the guest stops it hands this
//! virtual processor to a closure and enters again if that closure says to. It
//! decodes nothing and decides nothing: what an exit means is policy, and
//! policy belongs to whatever composed a guest out of these parts.
//!
//! It makes exactly two judgements of its own, and both are about itself rather
//! than about the guest. It checks the block once before the first entry, so
//! that a mistake in it is reported as the rule it breaks. And it recognizes
//! the exit code that means the processor refused the block, because that exit
//! executed no guest instruction — a loop that handed it on would spin forever
//! on a block that will never run.
//!
//! # The clean field is maintained, not published by hand
//!
//! The processor may keep parts of a control block in hardware between exits,
//! and the clean field is what says which parts are still worth reusing.
//! Getting it wrong in one direction costs performance and in the other runs a
//! guest on state that no longer exists, so it is not left to callers to
//! remember: a caller that edits the block calls [`Vcpu::soil`] with what it
//! edited, and [`Vcpu::run`] turns the accumulated edits into the field before
//! each entry. The steady state after the first entry is everything cached,
//! which is what makes an exit that changes nothing cost nothing extra.
//!
//! The first entry publishes a clean field of zero, because a block the
//! processor has never seen has nothing cached behind it.
//!
//! The translation-flush control is handled the same way and for the same
//! reason. A caller that took permission away in the guest's memory calls
//! [`Vcpu::flush`], and the next entry turns that into the narrowest command
//! this processor has for discarding one guest's translations — after which it
//! goes back to costing nothing, because the field is not one the processor
//! caches.
//!
//! # More than one control block
//!
//! A virtual processor whose guest runs guests of its own enters those through
//! control blocks of their own, which [`Vcpu::create_auxiliary`] adds beside
//! the one the virtual processor was created with, and [`Vcpu::select`] chooses
//! which one the next entry runs. Each block has its own clean field and its
//! own flush, kept apart, because the processor caches each by its own address.
//! Three kinds of accessor follow from that, and every caller uses the one its
//! question belongs to:
//!
//! - [`Vcpu::control`] and [`Vcpu::save`] are the *selected* block — the guest
//!   that is running, or that has just exited.
//! - [`Vcpu::primary_control`] and [`Vcpu::primary_save`] are always the
//!   virtual processor's own block, for state that belongs to the guest this
//!   hypervisor runs whichever block is entered: its pending events, its
//!   interrupt controller, its reset.
//! - [`Vcpu::vmload_set`], [`Vcpu::tsc_offset`] and [`Vcpu::guest_timestamp`]
//!   answer for state that is one per virtual processor at every level, which
//!   lives in the virtual processor's own block. The registers `VMLOAD` carries
//!   pass through any entry untouched, and the timestamp domain is the guest's
//!   own whatever it runs.
//!
//! With only the virtual processor's own block selected, which is all there is
//! until a block is added, the three agree.
//!
//! # Two invariants a caller keeps
//!
//! The processor identifies its cached copy of a block by the block's *physical
//! address* and by nothing else — not by the address space identifier, and not
//! by anything naming the guest. So a block that moves, or that is entered on a
//! different processor than last time, has a cache behind it that may belong to
//! something else entirely. Both are stated on [`Vcpu::run`]. A hypervisor with
//! one virtual processor per physical processor, which is what a pass-through
//! hypervisor is, satisfies both by construction.

use core::{arch::asm, ptr::NonNull};

use log::info;
use paging::{DirectMap, Frames};
use processor::{Features, SvmFeatures};
use svm::{
    CleanBits, ControlArea, ExitCode, Reason, SaveArea, Segment, Vmcb,
    avic::{AVIC_DOORBELL, AvicPhysicalTable},
    control::NestedPagingControl,
    intercept::{InterceptBitmap, Intercepts1, Intercepts2, Intercepts2Flags, TlbControl},
    msr::{EFER, IA32_PAT, IA32_TSC, IA32_TSC_ADJUST, SVM_KEY, TSC_RATIO, VM_CR, VM_HSAVE_PA},
    permissions::{MSRPM_BYTES, msrpm_position},
};
use x86_64::{
    PhysAddr,
    instructions::interrupts,
    registers::{control::EferFlags, model_specific::Msr},
    structures::paging::PhysFrame,
};

use crate::{
    Host, Invalid, Registers, VcpuError, invalid,
    invalid::{AvicLimits, Limits},
    protection,
    registers::{RAX, RSP},
    switch::{self, Block},
};

/// The permission bits for the registers this layer always intercepts.
///
/// Four protect the machine's virtualization extension — the host save
/// address among them, because a guest reaching it would move the page this
/// processor swaps the hypervisor's own state through — two define the
/// guest's offset timestamp domain, the ratio register is hidden because the
/// extension itself is hidden, the page-attribute table is virtualized
/// because under nested paging the guest's copy of it is a field of this block
/// rather than the register, and the interrupt controller's doorbell is
/// refused because it reaches physical processors, which no guest is owed.
/// Keeping them here makes their permission bits part
/// of every VCPU rather than policy a caller could forget to install.
const INTERCEPTED_MSRS: [u32; 9] = [
    VM_CR,
    SVM_KEY,
    VM_HSAVE_PA,
    EFER,
    IA32_TSC,
    IA32_TSC_ADJUST,
    TSC_RATIO,
    IA32_PAT,
    AVIC_DOORBELL,
];

/// The structures one guest's interrupt virtualization is built on, shared by
/// every one of its processors.
///
/// The hardware asks each control block for all three of these even though they
/// describe the guest as a whole rather than one of its processors: where the
/// guest's controller register page appears, and the two tables that translate
/// an interrupt's destination into one of its processors. They live here
/// because a control block is the only place the architecture lets them reach
/// the processor.
///
/// Programming them does not by itself turn the acceleration on: that is a
/// bit of the interrupt control, and a block may carry complete tables with it
/// left clear — which is what the architecture asks for, that the structures
/// be initialized even while they are not in use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AvicTables {
    /// The guest physical address its controllers' register page appears at,
    /// which the hardware matches its accesses against.
    pub apic_bar: PhysAddr,
    /// The table translating a logical controller identifier into the
    /// processors it names.
    pub logical_table: PhysAddr,
    /// The table describing each processor by its physical identifier, with the
    /// highest index in it that is valid.
    pub physical_table: AvicPhysicalTable,
}

/// Everything one virtual processor needs for the guest's interrupt
/// virtualization: the tables the whole guest shares, plus the page its own
/// controller registers are backed by.
///
/// The backing page is the only part that differs between the guest's
/// processors; each carries its own, and the hardware reads and writes the
/// controller's registers in it on the processor's behalf.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AvicProvision {
    /// The page this processor's controller registers are backed by.
    pub backing_page: PhysAddr,
    /// The structures the guest as a whole is built on.
    pub tables: AvicTables,
}

/// What a guest's control block has to be told about the guest before it can
/// run at all.
///
/// Where its memory is described, what its translations are tagged with, and —
/// optionally — the structures its interrupt virtualization runs on. The first
/// two belong to the guest as a whole, and so does most of the third; what is
/// per-processor about it travels with the processor that carries it.
/// Everything else a control block needs is either fixed by the architecture
/// or is guest state that nothing here writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Guest {
    /// Root of the nested page tables the guest's physical addresses are
    /// translated by.
    pub nested_cr3: PhysAddr,
    /// Which address space the guest's translations are tagged with. Never
    /// zero: zero is the host's own, and a guest given it is refused.
    ///
    /// One value for the whole guest, on every processor it runs on. A guest
    /// here may invalidate translations on every processor of the machine at
    /// once, and each of them matches that broadcast on this identifier alone —
    /// so a guest given one identifier here and a different one there would
    /// invalidate on the processor it was running on and leave every other
    /// holding exactly what it had just asked them to drop.
    pub asid: u32,
    /// The structures interrupt virtualization runs on, if the guest is to be
    /// given them. `None` leaves the control block's fields zeroed, which is
    /// what a guest without the acceleration must carry.
    pub avic: Option<AvicProvision>,
    /// A shared, immutable port permission map in contiguous page-aligned
    /// write-back memory, or `None` when no physical port is intercepted.
    /// The owning partition retains the allocation while any processor runs.
    pub io_permissions: Option<PhysAddr>,
}

/// Whether to enter the guest again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flow {
    /// Enter the guest again.
    Resume,
    /// Stop, and hand control back to whoever started the loop.
    Leave,
}

/// How many control blocks a virtual processor may enter besides its own.
pub const AUXILIARY_BLOCKS: usize = 4;

/// One of a virtual processor's control blocks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockId {
    /// The block the virtual processor was created with, and the one `VMLOAD`
    /// and `VMSAVE` always name.
    Primary,
    /// A block [`Vcpu::create_auxiliary`] added.
    Auxiliary(AuxiliarySlot),
}

impl BlockId {
    /// Whether two names are of the same block — `==`, where a comparison has
    /// to be made at compile time as well.
    const fn same(self, other: Self) -> bool {
        match (self, other) {
            (Self::Primary, Self::Primary) => true,
            (Self::Auxiliary(one), Self::Auxiliary(other)) => one as u8 == other as u8,
            _ => false,
        }
    }
}

/// Which of the [`AUXILIARY_BLOCKS`] places an added control block occupies.
///
/// One variant per place, so that a slot is an index the bookkeeping is known
/// to have room for without a check on the entry path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuxiliarySlot {
    /// The first place.
    First,
    /// The second place.
    Second,
    /// The third place.
    Third,
    /// The fourth place.
    Fourth,
}

impl AuxiliarySlot {
    /// Every place, in the order they are filled.
    pub const ALL: [Self; AUXILIARY_BLOCKS] =
        [Self::First, Self::Second, Self::Third, Self::Fourth];
}

/// A control block a virtual processor may enter instead of its own.
#[derive(Clone, Copy, Debug)]
struct Auxiliary {
    vmcb: NonNull<Vmcb>,
    phys: PhysAddr,
}

/// One virtual processor.
///
/// Not [`Send`] and not [`Sync`], and deliberately: a control block belongs to
/// the processor that has been entering it, because that processor is the one
/// whose cache is keyed on its address.
#[derive(Debug)]
pub struct Vcpu {
    block: Block,
    vmcb: NonNull<Vmcb>,
    vmcb_phys: PhysAddr,
    msrpm_phys: PhysAddr,
    auxiliary: [Option<Auxiliary>; AUXILIARY_BLOCKS],
    /// The selected block, which is what [`Vcpu::control`] and [`Vcpu::save`]
    /// reach — kept beside the choice so that neither has to look it up.
    current: NonNull<Vmcb>,
    host: &'static Host,
    tsc_adjust: u64,
    entries: Entries,
    /// Shared observations, rather than an interrupt-time borrow of this vCPU.
    #[cfg(not(feature = "no-crash"))]
    watchdog: Option<&'static crate::watchdog::Progress>,
}

impl Vcpu {
    /// Allocates a control block and programs the little of it that is not
    /// guest state.
    ///
    /// What is written is the mandatory intercept, nested paging together with
    /// the broadcast invalidation a guest is allowed under it, the two values
    /// in [`Guest`], and — if the guest carries them — the structures its
    /// interrupt virtualization runs on. Writing those structures does not
    /// enable the acceleration: the enable bits belong to the interrupt
    /// control and stay clear, so a block in this state has complete tables
    /// the processor is not yet asked to use. What is not written is every
    /// register the guest will run with: no instruction pointer, no stack
    /// pointer, no segments, no control registers. Those are a separate
    /// decision and a separate change, and a block in this state is
    /// infrastructure rather than a runnable guest — [`Vcpu::validate`] will
    /// say so.
    ///
    /// The block starts as a page of zeroes, which is what the architecture
    /// asks for: every reserved byte zero, and no clean bit set, which is
    /// what a block the processor has never seen must say.
    ///
    /// # Errors
    ///
    /// [`VcpuError::OutOfFrames`] if the chunk cannot spare a page, or
    /// [`VcpuError::Unreachable`] if the window onto physical memory does not
    /// reach it.
    pub fn create(
        host: &'static Host,
        frames: &mut Frames,
        window: DirectMap,
        guest: Guest,
    ) -> Result<Self, VcpuError> {
        let vmcb_phys = frames
            .allocate(0)
            .map_err(|_| VcpuError::OutOfFrames)?
            .start_address();
        let vmcb = window
            .ptr::<Vmcb>(vmcb_phys)
            .map_err(|_| VcpuError::Unreachable {
                phys: vmcb_phys.as_u64(),
            })?;
        let msrpm_phys = frames
            .allocate(1)
            .map_err(|_| VcpuError::OutOfFrames)?
            .start_address();
        let mut msrpm =
            window
                .ptr::<[u8; MSRPM_BYTES]>(msrpm_phys)
                .map_err(|_| VcpuError::Unreachable {
                    phys: msrpm_phys.as_u64(),
                })?;
        // SAFETY: the two-page run was just allocated to this VCPU, is zeroed,
        // and `msrpm` reaches all of it through the direct map.
        let msrpm = unsafe { msrpm.as_mut() };
        intercept(msrpm, INTERCEPTED_MSRS);
        let tsc_adjust = if processor::features().contains(Features::TSC_ADJUST) {
            // SAFETY: the feature bit establishes that the register exists, and
            // reading it has no side effects.
            unsafe { Msr::new(IA32_TSC_ADJUST).read() }
        } else {
            0
        };
        let mut vcpu = Self {
            block: Block::new(host.snapshot(), vmcb_phys),
            vmcb,
            vmcb_phys,
            msrpm_phys,
            auxiliary: [None; AUXILIARY_BLOCKS],
            current: vmcb,
            host,
            tsc_adjust,
            entries: Entries::new(flush_command(host.svm().features)),
            #[cfg(not(feature = "no-crash"))]
            watchdog: None,
        };

        let control = vcpu.primary_control_mut();
        // A guest permitted to enter a guest of its own could run one with a
        // control block this hypervisor never inspected, so the architecture
        // refuses to start a guest without this and it is not a policy choice.
        control.intercept_1 = Intercepts1::MSR_PROT;
        control.intercept_2 = Intercepts2::from_flags(Intercepts2Flags::VMRUN);
        control.msr_permissions = msrpm_phys.as_u64();
        if let Some(permissions) = guest.io_permissions {
            control.io_permissions = permissions.as_u64();
            control.intercept_1 |= Intercepts1::IOIO_PROT;
        }
        // Broadcast invalidation is handed to the guest wherever the processor
        // lets it be, because the alternative a guest falls back on is an
        // interprocessor interrupt per shootdown, every one of which is an exit
        // for the sender and an exit for each processor it reaches. Nothing has
        // to be intercepted for it: the processor replaces the address-space
        // identifier in the guest's operand with this block's, so an invalidation
        // reaches this guest's translations and no others, and one guest carries
        // one identifier on every processor of the machine, so the broadcast
        // reaches exactly the processors holding what it names. On a processor
        // without the control the bit does not exist and is left clear — such a
        // processor already lets a guest execute the instructions.
        control.nested_paging = NestedPagingControl::new()
            .with_enabled(true)
            .with_invlpgb_enable(host.svm().features.contains(SvmFeatures::INVLPGB_TLBSYNC));
        control.nested_cr3 = guest.nested_cr3.as_u64();
        control.asid = guest.asid;
        // The guest's branch records are its own wherever the processor can
        // keep them apart: it is entered with its recording controls and its
        // records, and an exit puts the hypervisor's back — which record
        // nothing. Left to the registers themselves, the guest's recording
        // would carry on through the hypervisor's own exit handling, and what
        // it read back would be the hypervisor's control flow.
        control.virtualization_control = control.virtualization_control.with_last_branch_record(
            host.svm()
                .features
                .contains(SvmFeatures::LBR_VIRTUALIZATION),
        );
        // The architecture wants these structures initialized even while the
        // acceleration is off: the enable bits stay clear, but the tables are
        // already where they must be when they are turned on.
        if let Some(avic) = guest.avic {
            control.avic_apic_bar = avic.tables.apic_bar.as_u64();
            control.avic_backing_page = avic.backing_page.as_u64();
            control.avic_logical_table = avic.tables.logical_table.as_u64();
            control.avic_physical_table = avic.tables.physical_table;
        }
        Ok(vcpu)
    }

    /// Gives the control blocks' pages back to the chunk, every added one
    /// included.
    ///
    /// By value, because a control block the processor may still have cached
    /// under its physical address must not be reachable afterwards — and taking
    /// the virtual processor apart is what guarantees nothing enters it again.
    ///
    /// # Errors
    ///
    /// [`VcpuError::Paging`] if the allocator does not recognize a page,
    /// which would mean it never came from the chunk.
    ///
    /// # Safety
    ///
    /// This virtual processor must not be running: no `VMRUN` naming any of its
    /// blocks may be in flight on any processor, and the pages are handed to
    /// whoever allocates next.
    pub unsafe fn release(self, frames: &mut Frames) -> Result<(), VcpuError> {
        for auxiliary in self.auxiliary.into_iter().flatten() {
            frames.release(PhysFrame::containing_address(auxiliary.phys), 0)?;
        }
        frames.release(PhysFrame::containing_address(self.msrpm_phys), 1)?;
        Ok(frames.release(PhysFrame::containing_address(self.vmcb_phys), 0)?)
    }

    /// Allocates a control block this virtual processor may enter instead of
    /// its own, and names it.
    ///
    /// The block is a page of zeroes — nothing intercepted, no guest state,
    /// and a clean field of zero, which is what a block the processor has
    /// never seen must say — and its first entry publishes that it has nothing
    /// cached. Filling it in is the caller's, through [`Vcpu::select`] and the
    /// accessors that reach the selected block.
    ///
    /// From the first added block on, a flush of the guest's memory discards
    /// every translation on this processor rather than the guest's own: the
    /// blocks added here run with address-space identifiers of their own, and
    /// their translations are derived from the same memory.
    ///
    /// # Errors
    ///
    /// [`VcpuError::NoAuxiliarySlot`] if [`AUXILIARY_BLOCKS`] blocks exist
    /// already, [`VcpuError::OutOfFrames`] if the chunk cannot spare a page, or
    /// [`VcpuError::Unreachable`] if the window onto physical memory does not
    /// reach it.
    pub fn create_auxiliary(
        &mut self,
        frames: &mut Frames,
        window: DirectMap,
    ) -> Result<BlockId, VcpuError> {
        let (slot, free) = AuxiliarySlot::ALL
            .into_iter()
            .zip(&mut self.auxiliary)
            .find(|(_, auxiliary)| auxiliary.is_none())
            .ok_or(VcpuError::NoAuxiliarySlot)?;
        let phys = frames
            .allocate(0)
            .map_err(|_| VcpuError::OutOfFrames)?
            .start_address();
        let vmcb = window
            .ptr::<Vmcb>(phys)
            .map_err(|_| VcpuError::Unreachable {
                phys: phys.as_u64(),
            })?;
        *free = Some(Auxiliary { vmcb, phys });
        let block = BlockId::Auxiliary(slot);
        self.entries.added(block);
        Ok(block)
    }

    /// Chooses the control block the next entry runs.
    ///
    /// [`Vcpu::control`] and [`Vcpu::save`] reach it from here on, and so do
    /// [`Vcpu::soil`] and [`Vcpu::flush`]. `VMLOAD` and `VMSAVE` go on naming
    /// the virtual processor's own block whichever is chosen.
    ///
    /// # Errors
    ///
    /// [`VcpuError::NoSuchBlock`] for a block this virtual processor did not
    /// add, which leaves the selection as it was.
    pub fn select(&mut self, block: BlockId) -> Result<(), VcpuError> {
        let (vmcb, phys) = match block {
            BlockId::Primary => (self.vmcb, self.vmcb_phys),
            BlockId::Auxiliary(slot) => self.auxiliary[slot as usize]
                .map(|auxiliary| (auxiliary.vmcb, auxiliary.phys))
                .ok_or(VcpuError::NoSuchBlock)?,
        };
        self.entries.select(block);
        self.current = vmcb;
        self.block.set_vmrun_target(phys);
        Ok(())
    }

    /// The control block the next entry runs.
    #[must_use]
    pub const fn selected(&self) -> BlockId {
        self.entries.selected
    }

    /// The host's side of a world switch on the processor this virtual
    /// processor runs on, which is the one calling this: a virtual processor
    /// never leaves the processor that created it.
    pub(crate) const fn host(&self) -> &'static Host {
        self.host
    }

    /// Binds this processor's permanent crash station before its first run.
    #[cfg(not(feature = "no-crash"))]
    pub fn watch(&mut self, progress: &'static crate::watchdog::Progress) {
        self.watchdog = Some(progress);
    }

    /// The shared watchdog observations, once this processor has a station.
    #[cfg(not(feature = "no-crash"))]
    #[must_use]
    pub const fn watchdog(&self) -> Option<&'static crate::watchdog::Progress> {
        self.watchdog
    }

    /// Borrows the selected block and the distinct primary block for recording.
    #[cfg(not(feature = "no-crash"))]
    pub(crate) fn watched(&self) -> (crate::watchdog::Run<'_>, Option<crate::watchdog::Run<'_>>) {
        use crate::watchdog::{Level, Run};

        let primary = Run {
            level: Level::L1,
            physical: self.vmcb_phys,
            control: self.primary_control(),
            save: self.primary_save(),
        };
        if self.selected() == BlockId::Primary {
            (primary, None)
        } else {
            (
                Run {
                    level: Level::L2,
                    physical: self.block.vmrun_target(),
                    control: self.control(),
                    save: self.save(),
                },
                Some(primary),
            )
        }
    }

    /// Runs the guest until `handler` says to stop.
    ///
    /// [`RunHandler::exited`] runs when the host's own
    /// state is back in the processor and both interrupt flags — the global one
    /// and the ordinary one — are set, so it may do anything the hypervisor can
    /// normally do, including taking an interrupt, which is how an interrupt
    /// that arrived while the guest was running reaches the host's handler.
    /// [`RunHandler::entering`] runs with the global flag clear, because it is
    /// the last decision before the guest runs and nothing may arrive
    /// between the decision and the entry; the ordinary flag is set there
    /// too, and is set when this returns, but with the global flag clear it
    /// delivers nothing — so an entry handler must not wait for an
    /// interrupt.
    ///
    /// # Errors
    ///
    /// [`VcpuError::Invalid`] if the control block breaks one of the
    /// architecture's rules, either as this found it or as the processor
    /// reported it. Nothing is rolled back: a block the processor refuses has
    /// run no guest instruction, so there is nothing to roll back.
    ///
    /// # Safety
    ///
    /// The control block must not have been entered on another processor since
    /// it was last entered on this one, and must not have been moved to a
    /// different physical page — the processor identifies its cached copy of a
    /// block by that address alone, so either would run the guest on state
    /// belonging to something else. Neither can happen to a virtual processor
    /// that stays on the physical processor it was created on.
    ///
    /// The guest state in the block must describe a guest this hypervisor is
    /// entitled to run: entering one is handing it the processor.
    pub unsafe fn run(&mut self, handler: &mut impl RunHandler) -> Result<(), VcpuError> {
        if let Some(invalid) = self.validate() {
            return Err(VcpuError::Invalid(invalid));
        }

        // Once, rather than around every entry. With interrupt masking
        // virtualized, SVM takes the host's interrupt flag at entry as the mask
        // for physical interrupts while the guest runs, so the flag has to be
        // set here — but nothing in the loop below clears it, and the global
        // flag is what excludes interrupts where they must be excluded. A pair
        // of flag instructions per exit would buy nothing that the global flag
        // is not already buying.
        interrupts::enable();

        loop {
            #[cfg(not(feature = "no-crash"))]
            if let Some(watchdog) = self.watchdog {
                watchdog.set_state(crate::watchdog::State::Preparing);
            }
            // SAFETY: `Host::install` enabled SVM on this processor. VMRUN
            // restores GIF on the successful path; the early return below
            // restores it explicitly.
            unsafe { switch::disable_global_interrupts() };
            if handler.entering(self) == Flow::Leave {
                // SAFETY: GIF was cleared immediately above and no VMRUN has
                // occurred to restore it.
                unsafe { switch::enable_global_interrupts() };
                return Ok(());
            }
            // Consumed by the entry it applies to: whatever the exit before it
            // edited is published now, and what the next entry publishes starts
            // again from everything cached and nothing flushed.
            let entry = self.entries.take();
            let control = self.control_mut();
            control.clean = entry.clean;
            control.tlb_control = entry.tlb;

            #[cfg(not(feature = "no-crash"))]
            if let Some(watchdog) = self.watchdog {
                let (run, primary) = self.watched();
                watchdog.entering(&run, primary.as_ref());
            }

            // SAFETY: the block was checked above and after every exit that
            // edited it, `Host::install` enabled the extension and programmed
            // the host state-save address on this processor, and the snapshot
            // the block carries comes from that same call on this same
            // processor. The block it enters is this virtual processor's own
            // or one it added, set by `select`, and `VMLOAD` and `VMSAVE` name
            // its own. The caller guarantees no block has moved or been
            // entered elsewhere. GIF is clear across the final preparation and
            // switch, so physical interrupts cannot observe partially restored
            // state, and the interrupt flag was set before the loop and has
            // not been cleared since.
            unsafe {
                switch::enter(&mut self.block, self.vmcb_phys);
            }

            #[cfg(not(feature = "no-crash"))]
            if let Some(watchdog) = self.watchdog {
                let (run, primary) = self.watched();
                watchdog.exited(&run, primary.as_ref());
            }
            // SAFETY: the switch restored every host register and left GIF
            // clear. Publish the exit before delivering any NMI it raised.
            unsafe { switch::enable_global_interrupts() };
            #[cfg(not(feature = "no-crash"))]
            if let Some(watchdog) = self.watchdog {
                watchdog.resumed();
            }

            if self.control().exit_code == ExitCode::INVALID {
                // No guest instruction ran, so resuming would produce this exit
                // again forever. The check is re-run rather than reported bare,
                // because the whole value of this exit is the rule behind it.
                return Err(VcpuError::Invalid(
                    self.validate().unwrap_or(Invalid::Unexplained),
                ));
            }
            if handler.exited(self) == Flow::Leave {
                return Ok(());
            }
        }
    }

    /// The first rule of the architecture's the selected control block breaks,
    /// or `None` if it breaks none.
    ///
    /// Worth calling after editing a block and before running it again:
    /// entering with a block the processor refuses reports one code and no
    /// detail, where this reports the rule.
    #[must_use]
    pub fn validate(&self) -> Option<Invalid> {
        invalid::check(self.control(), self.save(), Limits::host(self.host.svm()))
    }

    /// The rule that would make turning the interrupt acceleration on refuse
    /// this block, or `None` if none would.
    ///
    /// `x2avic` says which of the two controller modes the acceleration would
    /// be armed in, and `max_index` the extent the table of virtual processors
    /// would be published with. Asked *before* the enable bits are set, because
    /// the processor's own verdict on them arrives as an exit that executed no
    /// guest instruction and cannot be resumed from: a block armed and then
    /// refused ends its guest, where one refused here is one whose interrupts
    /// the host goes on delivering in software.
    ///
    /// Successful arming removes the software-owned CR8-write intercept. Check
    /// that planned state without weakening validation of the block actually
    /// entered or removing the live intercept before preparation succeeds.
    #[must_use]
    pub fn avic_refusal(&self, x2avic: bool, max_index: u16) -> Option<Invalid> {
        let mut planned = *self.primary_control();
        intercept_task_priority(&mut planned, false);
        invalid::arming(
            &planned,
            x2avic,
            max_index,
            processor::physical_address_bits(),
            AvicLimits::of(self.host.svm().features),
        )
    }

    /// Selects interception of primary CR8 writes.
    ///
    /// Software delivery asks for it while the emulated task priority has a
    /// subclass, which a write that keeps the priority class still clears and
    /// which nothing but an exit can show it. Hardware delivery performs that
    /// update in the backing page and forbids this intercept.
    pub fn intercept_task_priority(&mut self, intercepted: bool) {
        if intercept_task_priority(self.primary_control_mut(), intercepted) {
            self.soil_block(BlockId::Primary, CleanBits::INTERCEPTS);
        }
    }

    /// Selects interception of primary CR3 writes, which is how the host sees
    /// every address space the guest loads.
    ///
    /// The intercept is a fault: the write has not happened when the exit is
    /// taken, and the host performs it.
    pub fn intercept_address_space_loads(&mut self, intercepted: bool) {
        if intercept_write(self.primary_control_mut(), CR3_WRITE, intercepted) {
            self.soil_block(BlockId::Primary, CleanBits::INTERCEPTS);
        }
    }

    /// Selects interception of `#DB` and `MOV DR0..=DR7` reads and writes on
    /// the primary control block while hardware-breakpoint kprobes are armed.
    ///
    /// When `keep_debug` is `true`, clearing kprobe intercepts leaves `#DB`
    /// intercepted (for example while software-emulated `GIF` is clear).
    pub fn intercept_kprobe(&mut self, intercepted: bool, keep_debug: bool) {
        /// Exception vector 1 (`#DB`) bit in the 32-bit exception intercept
        /// vector.
        const DEBUG_EXCEPTION_BIT: u32 = 1 << 1;
        /// Read and write bits for `DR0`–`DR7` in `DebugRegisterIntercepts`.
        const DR0_TO_DR7_MASK: u32 = 0x00FF_00FF;

        let control = self.primary_control_mut();
        let dr_before = control.intercept_debug_registers;
        let exc_before = control.intercept_exceptions;
        let (dr, exc) = if intercepted {
            (
                svm::intercept::DebugRegisterIntercepts::from_bits(
                    dr_before.bits() | DR0_TO_DR7_MASK,
                ),
                svm::intercept::ExceptionIntercepts::from_bits(
                    exc_before.bits() | DEBUG_EXCEPTION_BIT,
                ),
            )
        } else {
            let exc_bits = if keep_debug {
                exc_before.bits() | DEBUG_EXCEPTION_BIT
            } else {
                exc_before.bits() & !DEBUG_EXCEPTION_BIT
            };
            (
                svm::intercept::DebugRegisterIntercepts::from_bits(
                    dr_before.bits() & !DR0_TO_DR7_MASK,
                ),
                svm::intercept::ExceptionIntercepts::from_bits(exc_bits),
            )
        };
        if dr != dr_before || exc != exc_before {
            control.intercept_debug_registers = dr;
            control.intercept_exceptions = exc;
            self.soil_block(BlockId::Primary, CleanBits::INTERCEPTS);
        }
    }

    /// Arms or clears `#DB` (exception vector 1) interception on the primary
    /// control block without touching `MOV DR` intercepts.
    pub fn intercept_debug(&mut self, intercepted: bool) {
        const DEBUG_EXCEPTION_BIT: u32 = 1 << 1;

        let control = self.primary_control_mut();
        let exc_before = control.intercept_exceptions;
        let bits = if intercepted {
            exc_before.bits() | DEBUG_EXCEPTION_BIT
        } else {
            exc_before.bits() & !DEBUG_EXCEPTION_BIT
        };
        let exc = svm::intercept::ExceptionIntercepts::from_bits(bits);
        if exc != exc_before {
            control.intercept_exceptions = exc;
            self.soil_block(BlockId::Primary, CleanBits::INTERCEPTS);
        }
    }

    /// Marks the groups of the selected control block that have just been
    /// edited, so the next entry into it makes the processor read them again.
    ///
    /// Clearing more than was edited only costs a re-read; clearing less runs
    /// the guest on state that is no longer there. When unsure, clear.
    pub const fn soil(&mut self, groups: CleanBits) {
        self.entries.soil(self.entries.selected, groups);
    }

    /// The same for a block named outright, whichever is selected — what a
    /// caller editing the virtual processor's own block uses.
    pub const fn soil_block(&mut self, block: BlockId, groups: CleanBits) {
        self.entries.soil(block, groups);
    }

    /// Discards this guest's cached translations on the way into the next
    /// entry.
    ///
    /// What a caller calls after taking permission away in the guest's nested
    /// page tables. The processor may hold a translation those tables no longer
    /// justify, and nothing but a flush gets rid of it — filling an entry that
    /// was empty needs none of this, because the walker notices a constraint
    /// being lifted on its own.
    ///
    /// Consumed by the entry it applies to, so one edit costs one flush rather
    /// than a flush on every entry for the rest of the guest's life. That entry
    /// is the selected block's, so this is called once the next entry's block
    /// has been chosen. Once a block has been added the flush discards every
    /// translation on this processor, because the added blocks' translations
    /// come from the same memory under identifiers of their own.
    pub const fn flush(&mut self) {
        self.entries.flush(self.entries.selected);
    }

    /// Discards one block's cached translations on the way into its next entry,
    /// as `command` says.
    ///
    /// For a flush asked for on behalf of the guest that block runs, which
    /// concerns that block's address space alone. Never weaker than a flush
    /// already owed, and on a processor that cannot flush by identifier a
    /// command that would is carried out by discarding everything.
    pub const fn flush_block(&mut self, block: BlockId, command: TlbControl) {
        self.entries.flush_block(block, command);
    }

    /// Discards this processor's cached translations of the linear address
    /// `address` in the address space `asid`, now.
    ///
    /// The one invalidation that names an address space other than the running
    /// one, which is what a guest invalidating a page of one of its own guests
    /// needs: no entry is involved, and the translations of every other address
    /// and every other address space are kept.
    pub fn invalidate_page(&self, address: u64, asid: u32) {
        // SAFETY: a virtual processor exists on this processor only once
        // `Host::install` has enabled the extension here, so the instruction
        // executes rather than faulting, and this image runs at the privilege
        // it requires. It touches no memory: it only discards cached
        // translations, which the processor rebuilds from the page tables on
        // the next access, so no address or identifier can make it unsound.
        unsafe {
            core::arch::asm!(
                "invlpga rax, ecx",
                in("rax") address,
                in("ecx") asid,
                options(nostack, preserves_flags),
            );
        }
    }

    /// The timestamp counter value the guest observes now.
    ///
    /// Hardware applies the same wrapping addition to native `RDTSC` and
    /// `RDTSCP` in guest mode. This is the matching answer for an intercepted
    /// read of the architectural timestamp-counter register, in the guest's
    /// own timestamp domain whichever block is selected.
    #[must_use]
    pub fn guest_timestamp(&self) -> u64 {
        processor::timestamp().wrapping_add(self.tsc_offset())
    }

    /// The offset hardware adds to this guest's timestamp counter.
    ///
    /// The virtual processor's own block's, whichever block is selected: the
    /// guest's clock is one clock, and a block it runs a guest of its own
    /// through adds that guest's offset to this one rather than replacing it.
    #[must_use]
    pub fn tsc_offset(&self) -> u64 {
        self.primary_control().tsc_offset
    }

    /// The registers `VMLOAD` and `VMSAVE` carry, as the guest last left them,
    /// whichever block is selected.
    ///
    /// They live in the virtual processor's own block because that is the block
    /// the world switch names for both instructions, whatever it enters: they
    /// are one set of registers at every level. While an exit is handled the
    /// processor's own copies hold the host's, so this is the only place the
    /// guest's are.
    #[must_use]
    pub fn vmload_set(&self) -> VmloadSet<'_> {
        VmloadSet {
            save: self.primary_save(),
        }
    }

    /// The page-attribute table this guest's own mappings are interpreted
    /// through.
    ///
    /// Under nested paging this field is the guest's `IA32_PAT` and the
    /// register of that name is the host's, so this is what an intercepted
    /// read of it has to answer with. Reaching for the machine's register
    /// instead would tell the guest about memory types that are not the
    /// ones its mappings get.
    #[must_use]
    pub fn guest_pat(&self) -> u64 {
        self.save().g_pat
    }

    /// Sets it, or reports the rule that makes the value one the processor
    /// would refuse the guest for.
    ///
    /// Refused rather than stored, for the reason a reserved bit of the
    /// extended feature register is: the entry check examines this field
    /// whenever nested paging is on, so a save area holding an encoding the
    /// architecture does not define stops the guest with a control block
    /// the hypervisor cannot enter — where what the guest is owed is the
    /// general protection fault its own architecture promised it for the
    /// `WRMSR`.
    ///
    /// # Errors
    ///
    /// [`Invalid::PatEncoding`] naming the field and the encoding, for a value
    /// with a byte that is not a memory type.
    pub fn set_guest_pat(&mut self, value: u64) -> Result<(), Invalid> {
        if let Some(invalid) = invalid::pat(value) {
            return Err(invalid);
        }
        if value == self.save().g_pat {
            return Ok(());
        }
        self.save_mut().g_pat = value;
        self.soil(CleanBits::NESTED_PAGING);
        Ok(())
    }

    /// Changes the offset hardware adds to this guest's timestamp counter.
    ///
    /// The virtual processor's own block's, as [`Vcpu::tsc_offset`] reads it.
    /// The field belongs to the intercept clean group, so changing it also
    /// makes the next entry into that block reload the group rather than use
    /// a cached copy.
    pub fn set_tsc_offset(&mut self, offset: u64) {
        if self.primary_control().tsc_offset == offset {
            return;
        }
        self.primary_control_mut().tsc_offset = offset;
        self.soil_block(BlockId::Primary, CleanBits::INTERCEPTS);
    }

    /// The guest's cumulative timestamp-counter adjustment.
    #[must_use]
    pub const fn tsc_adjust(&self) -> u64 {
        self.tsc_adjust
    }

    /// Stores the guest's cumulative timestamp-counter adjustment.
    pub const fn set_tsc_adjust(&mut self, adjustment: u64) {
        self.tsc_adjust = adjustment;
    }

    /// The guest's live protection-key rights when its paging mode uses them.
    ///
    /// The world switch leaves `PKRU` in the processor. This reads it while
    /// handling an exit on the processor that owns this virtual processor;
    /// the host does not otherwise read or write the register. `None` means
    /// the processor lacks protection keys or the guest has not enabled them.
    #[must_use]
    pub fn protection_key_rights(&self) -> Option<u32> {
        protection::read(self.save())
    }

    /// Why the guest stopped, or `None` for a code the architecture does not
    /// define.
    #[must_use]
    pub fn reason(&self) -> Option<Reason> {
        self.control().exit_code.reason()
    }

    /// The general-purpose registers the hardware leaves to the hypervisor.
    #[must_use]
    pub const fn registers(&self) -> &Registers {
        &self.block.registers
    }

    /// The same, to write.
    pub const fn registers_mut(&mut self) -> &mut Registers {
        &mut self.block.registers
    }

    /// The register an encoded four-bit number names.
    ///
    /// The two the hardware carries itself come from the state-save area and
    /// the rest from the register block, which is what lets a caller act on
    /// the operand an intercept reported without knowing where it lives.
    #[must_use]
    pub fn gpr(&self, number: u8) -> u64 {
        let number = number & NUMBER;
        match self.block.registers.by_number(number) {
            Some(value) => value,
            None if number == RAX => self.save().rax,
            // The block holds all sixteen but these two, so this is the other.
            None => self.save().rsp,
        }
    }

    /// Writes the register an encoded four-bit number names.
    ///
    /// Soils the clean field where the register is one the processor caches.
    /// Neither the accumulator nor the stack pointer is cached, so writing
    /// either needs nothing cleared.
    pub fn set_gpr(&mut self, number: u8, value: u64) {
        let number = number & NUMBER;
        if self.block.registers.set_by_number(number, value) {
            return;
        }
        if number == RAX {
            self.save_mut().rax = value;
        } else {
            self.save_mut().rsp = value;
        }
    }

    /// How the guest in the selected block runs, and how it stopped.
    #[must_use]
    pub fn control(&self) -> &ControlArea {
        // SAFETY: the selected block is a page of the reserved chunk this
        // virtual processor owns — its own or one it added — reached through
        // the window, and `&self` is what keeps it from being written while
        // this reference lives. The processor writes it only during `VMRUN`,
        // which needs `&mut self`.
        unsafe { &self.current.as_ref().control }
    }

    /// The same, to write. Editing it means calling [`Vcpu::soil`] with what
    /// was edited.
    pub fn control_mut(&mut self) -> &mut ControlArea {
        // SAFETY: as in `control`, with `&mut self` making this the only
        // reference.
        unsafe { &mut self.current.as_mut().control }
    }

    /// The selected block whole, to write — for a caller that builds a block
    /// rather than editing one. Writing it means calling [`Vcpu::soil`] with
    /// what changed.
    pub fn block_mut(&mut self) -> &mut Vmcb {
        // SAFETY: as in `control_mut`, for the whole block rather than one of
        // its halves.
        unsafe { self.current.as_mut() }
    }

    /// How the guest in the virtual processor's own block runs, whichever
    /// block is selected.
    #[must_use]
    pub fn primary_control(&self) -> &ControlArea {
        // SAFETY: as in `control`, for the block this virtual processor was
        // created with.
        unsafe { &self.vmcb.as_ref().control }
    }

    /// The same, to write. Editing it means calling [`Vcpu::soil_block`] for
    /// [`BlockId::Primary`] with what was edited.
    pub fn primary_control_mut(&mut self) -> &mut ControlArea {
        // SAFETY: as in `primary_control`, with `&mut self` making this the
        // only reference.
        unsafe { &mut self.vmcb.as_mut().control }
    }

    /// Makes the guest's reads and writes of these model-specific registers
    /// exit instead.
    ///
    /// Which registers a guest may not have is policy, and policy does not
    /// belong here — this takes whichever ones the caller names and says
    /// nothing about what they are for. The registers this layer intercepts on
    /// its own account are the virtualization registers a guest could use to
    /// reach the host's extension and the timestamp registers whose semantics
    /// depend on this control block's offset.
    ///
    /// An index outside the three ranges the architecture gives the permission
    /// map is skipped rather than refused: the map cannot express one, so the
    /// guest reaches it directly, and that is a fact about the architecture
    /// rather than a mistake by the caller.
    ///
    /// # Errors
    ///
    /// [`VcpuError::Unreachable`] if the permission map cannot be reached
    /// through `window`.
    pub fn intercept_msrs(
        &mut self,
        window: DirectMap,
        msrs: impl IntoIterator<Item = u32>,
    ) -> Result<(), VcpuError> {
        let map = self.permission_map(window)?;
        intercept(map, msrs);
        self.soil_block(BlockId::Primary, CleanBits::PERMISSION_MAPS);
        Ok(())
    }

    /// Lets the guest's reads and writes of these model-specific registers
    /// reach their destination without an exit, per direction.
    ///
    /// The complement of [`Vcpu::intercept_msrs`], and like it policy-free:
    /// what makes an access safe to hand to the guest is the caller's
    /// judgement, stated in the set it passes. An index the permission map
    /// does not cover is skipped, as in [`Vcpu::intercept_msrs`]: accesses to
    /// it are intercepted unconditionally, and no bit exists to clear.
    ///
    /// Giving an access back is the one direction the caller must order for
    /// itself: a register the guest believes it owns while whatever made the
    /// access safe no longer holds is one the guest reaches unprotected, so
    /// interception must be restored — [`Vcpu::intercept_msrs`] over the same
    /// set does it, and setting a bit already set changes nothing — before
    /// whatever made the access safe is taken away.
    ///
    /// # Errors
    ///
    /// [`VcpuError::Unreachable`] if the permission map cannot be reached
    /// through `window`.
    pub fn passthrough_msrs(
        &mut self,
        window: DirectMap,
        msrs: impl IntoIterator<Item = MsrPassthrough>,
    ) -> Result<(), VcpuError> {
        let map = self.permission_map(window)?;
        passthrough(map, msrs);
        self.soil_block(BlockId::Primary, CleanBits::PERMISSION_MAPS);
        Ok(())
    }

    /// This virtual processor's permission map, reached through the window —
    /// the map its own block names.
    ///
    /// # Errors
    ///
    /// [`VcpuError::Unreachable`] if the window does not reach the page.
    fn permission_map(&mut self, window: DirectMap) -> Result<&mut [u8; MSRPM_BYTES], VcpuError> {
        let mut map = window
            .ptr::<[u8; MSRPM_BYTES]>(self.msrpm_phys)
            .map_err(|_| VcpuError::Unreachable {
                phys: self.msrpm_phys.as_u64(),
            })?;
        // SAFETY: this map belongs to this VCPU, was allocated for it and is
        // reached through the direct map. The guest is not running: a VCPU is
        // not `Send`, so the only processor that could have entered it is this
        // one, and this one is here.
        Ok(unsafe { map.as_mut() })
    }

    /// Puts this virtual processor into the state a real one is in when a
    /// start-up message naming `page` has released it.
    ///
    /// What a hypervisor does when the guest starts one of its own processors.
    pub fn start_at(&mut self, page: u8) {
        self.reborn(SaveArea::started_at(page));
    }

    /// Puts this virtual processor into the state a real one is in when an
    /// `INIT` has reset it, which is executing at the machine's reset vector.
    ///
    /// What a hypervisor does when the guest resets the processor it came up
    /// on: only application processors are held waiting to be started,
    /// because the bootstrap processor is the one that starts them.
    pub fn restart(&mut self) {
        self.reborn(SaveArea::at_reset());
    }

    /// Replaces everything this virtual processor was with the state a
    /// processor coming out of reset has.
    ///
    /// Nothing is edited: the whole state-save area is replaced, because a
    /// processor coming out of reset keeps nothing of what it was doing before,
    /// and an edit would leave whatever this virtual processor was last running
    /// showing through wherever the reset state happens to agree with zero.
    ///
    /// Two values the architecture would leave at reset are supplied anyway,
    /// and both are forced rather than chosen. The virtualization-enable bit,
    /// without which the processor refuses to enter the guest at all. And the
    /// guest's page-attribute table, which under nested paging is what its page
    /// tables are interpreted through — left at its own reset value of zero,
    /// every one of the guest's mappings would be uncacheable, which is correct
    /// and slow enough to look like a machine that has stopped.
    ///
    /// The cached copy of the block is abandoned in full, and so are this
    /// guest's cached translations on this processor: everything the processor
    /// remembers about this virtual processor describes one that no longer
    /// exists.
    ///
    /// It is the virtual processor's own block that is reset, whichever is
    /// selected: a reset is of the guest this hypervisor runs.
    fn reborn(&mut self, mut save: SaveArea) {
        save.efer |= EferFlags::SECURE_VIRTUAL_MACHINE_ENABLE.bits();
        save.g_pat = paging::cpu::PAT_AT_RESET;
        *self.primary_save_mut() = save;
        // Reset clears every general-purpose register but one: the data register
        // holds the processor's own family, model and stepping, which is how
        // sixteen-bit code that predates `CPUID` identified what it was running
        // on. It is this processor's signature because that is the processor the
        // guest is running on.
        self.block.registers = Registers::zeroed();
        self.block.registers.rdx = u64::from(processor::cpuid(FEATURE_LEAF, 0).eax);
        self.soil_block(BlockId::Primary, CleanBits::ALL_CACHED);
        self.entries.flush(BlockId::Primary);
    }

    /// The register state the guest in the selected block runs with, and
    /// stopped in.
    #[must_use]
    pub fn save(&self) -> &SaveArea {
        // SAFETY: as in `control`.
        unsafe { &self.current.as_ref().save }
    }

    /// The same, to write.
    pub fn save_mut(&mut self) -> &mut SaveArea {
        // SAFETY: as in `control_mut`.
        unsafe { &mut self.current.as_mut().save }
    }

    /// The register state of the guest in the virtual processor's own block,
    /// whichever block is selected.
    #[must_use]
    pub fn primary_save(&self) -> &SaveArea {
        // SAFETY: as in `primary_control`.
        unsafe { &self.vmcb.as_ref().save }
    }

    /// The same, to write. Editing a cached group of it means calling
    /// [`Vcpu::soil_block`] for [`BlockId::Primary`].
    pub fn primary_save_mut(&mut self) -> &mut SaveArea {
        // SAFETY: as in `primary_control_mut`.
        unsafe { &mut self.vmcb.as_mut().save }
    }

    /// Where the virtual processor's own control block is, which is the address
    /// the processor is given and the identity its cache is keyed on.
    #[must_use]
    pub const fn vmcb(&self) -> PhysAddr {
        self.vmcb_phys
    }

    /// Logs what this virtual processor is, and whether it would run.
    pub fn describe(&self, who: &str) {
        let control = self.primary_control();
        info!(
            "{who}: vcpu control block at {:#x}, asid {}, npt at {:#x}",
            self.vmcb_phys, control.asid, control.nested_cr3,
        );
        match self.validate() {
            Some(invalid) => info!("{who}: vcpu would not enter: {invalid}"),
            None => info!("{who}: vcpu would enter"),
        }
    }
}

/// Edits only the CR8-write intercept, returning whether it changed.
fn intercept_task_priority(control: &mut ControlArea, intercepted: bool) -> bool {
    intercept_write(control, CR8_WRITE, intercepted)
}

/// Edits only the intercept of the control-register write `write`, returning
/// whether it changed.
fn intercept_write(control: &mut ControlArea, write: ExitCode, intercepted: bool) -> bool {
    let before = control.intercept_bitmap();
    // Unchanged CR3/CR8 policy needs one bit test, not two copied bitmaps and
    // a general aggregate comparison on every entry.
    if before.intercepts(write) == intercepted {
        return false;
    }
    let after = if intercepted {
        before.with(write)
    } else {
        before.difference(InterceptBitmap::EMPTY.with(write))
    };
    if before == after {
        return false;
    }
    control.set_intercept_bitmap(after);
    true
}

/// Phase-specific decisions around a guest world switch.
///
/// Separate methods let each phase specialize without a shared dispatch or
/// stack frame. Both run on the physical processor that owns `vcpu`.
pub trait RunHandler {
    /// Prepares the final guest block with GIF clear; must not wait for
    /// interrupts.
    fn entering(&mut self, vcpu: &mut Vcpu) -> Flow;

    /// Answers the exit after host state and interrupt delivery are restored.
    fn exited(&mut self, vcpu: &mut Vcpu) -> Flow;
}

/// Which side of a service guest transition is invoking its callback.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RunPhase {
    /// The control block is prepared and the guest is about to be entered.
    Enter,
    /// The guest has exited and the callback may inspect and answer the exit.
    Exit,
}

/// What the next entry publishes about the processor's cached copy of the
/// control block and about this guest's cached translations.
///
/// The two together rather than apart, because they are the same value: what
/// one exit's edits owe the entry after it. Every entry reads both and resets
/// both, and neither is ever read or reset without the other — so keeping them
/// adjacent in one value is what lets that be one load and one store on a path
/// that is taken as often as a guest exits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
struct Entry {
    /// Which groups the processor may take from its own cache.
    clean: CleanBits,
    /// What it must discard of this guest's translations first.
    tlb: TlbControl,
}

impl Entry {
    /// What an entry following an exit that edited nothing publishes: every
    /// group reusable, nothing flushed. The steady state, and what every entry
    /// resets to — which is what makes such an exit cost nothing extra.
    const CACHED: Self = Self {
        clean: CleanBits::ALL_CACHED,
        tlb: TlbControl::DoNothing,
    };

    /// What the first entry into a block publishes. The processor has never
    /// seen it, so it has nothing cached that could be reused and nothing of
    /// this guest's to discard.
    const UNSEEN: Self = Self {
        clean: CleanBits::nothing_cached(),
        tlb: TlbControl::DoNothing,
    };
}

/// What the next entry of each of a virtual processor's control blocks
/// publishes, and which block that next entry runs.
///
/// Apart per block because the processor caches each block by its own address
/// and an entry publishes only for the block it runs: an edit to a block that
/// is not entered next still has to reach the processor when it is.
///
/// The selected block's is held apart from the rest, because it is the one
/// nearly every exit edits and every entry reads: reaching it costs what
/// reaching a single block's did, and choosing another block — which happens
/// far less often than either — is what moves entries between the two places.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Entries {
    /// The block the next entry runs.
    selected: BlockId,
    /// What that block's next entry publishes.
    current: Entry,
    /// What the virtual processor's own block's next entry publishes, while
    /// another block is selected.
    primary: Entry,
    /// The same for each auxiliary slot, in slot order.
    auxiliary: [Entry; AUXILIARY_BLOCKS],
    /// The narrowest flush that discards the guest's own translations on this
    /// processor.
    own: TlbControl,
    /// Whether a block has been added. Its translations are derived from the
    /// same memory under identifiers of its own, so from then on discarding
    /// the guest's own is no longer enough.
    shared: bool,
}

impl Entries {
    /// A virtual processor with only its own block, selected, which nothing has
    /// entered.
    ///
    /// A block the processor has never seen has nothing cached behind it, and a
    /// guest that has never run has cached no translation of its own.
    const fn new(own: TlbControl) -> Self {
        Self {
            selected: BlockId::Primary,
            current: Entry::UNSEEN,
            primary: Entry::UNSEEN,
            auxiliary: [Entry::UNSEEN; AUXILIARY_BLOCKS],
            own,
            shared: false,
        }
    }

    /// Records a newly added block, which nothing has entered yet.
    const fn added(&mut self, block: BlockId) {
        *self.of(block) = Entry::UNSEEN;
        self.shared = true;
    }

    /// Makes `block` the one the next entry runs, keeping what every block owes
    /// with the block that owes it.
    const fn select(&mut self, block: BlockId) {
        if block.same(self.selected) {
            return;
        }
        *self.parked(self.selected) = self.current;
        self.current = *self.parked(block);
        self.selected = block;
    }

    /// The entry `block` publishes next.
    const fn of(&mut self, block: BlockId) -> &mut Entry {
        if block.same(self.selected) {
            &mut self.current
        } else {
            self.parked(block)
        }
    }

    /// Where `block`'s entry is kept while another block is selected.
    const fn parked(&mut self, block: BlockId) -> &mut Entry {
        match block {
            BlockId::Primary => &mut self.primary,
            BlockId::Auxiliary(slot) => &mut self.auxiliary[slot as usize],
        }
    }

    /// Clears `groups` from what `block`'s next entry may take from the cache.
    const fn soil(&mut self, block: BlockId, groups: CleanBits) {
        let entry = self.of(block);
        entry.clean = entry.clean.soil(groups);
    }

    /// Makes `block`'s next entry discard what the guest's memory justified
    /// before: the guest's own translations, or every translation once a block
    /// has been added.
    const fn flush(&mut self, block: BlockId) {
        let command = if self.shared {
            TlbControl::FlushAll
        } else {
            self.own
        };
        self.owe(block, command);
    }

    /// Makes `block`'s next entry carry out `command`, as strongly as this
    /// processor can.
    const fn flush_block(&mut self, block: BlockId, command: TlbControl) {
        // Flushing by identifier is either available for every command that
        // asks for it or for none, and the narrowest flush for the guest's own
        // translations is the one that says which.
        let command = match (self.own, command) {
            (TlbControl::FlushAll, TlbControl::FlushGuest | TlbControl::FlushGuestNonGlobal) => {
                TlbControl::FlushAll
            }
            _ => command,
        };
        self.owe(block, command);
    }

    /// Adds `command` to what `block`'s next entry flushes, keeping whichever
    /// of the two discards more.
    const fn owe(&mut self, block: BlockId, command: TlbControl) {
        let entry = self.of(block);
        if breadth(command) > breadth(entry.tlb) {
            entry.tlb = command;
        }
    }

    /// What the selected block's entry publishes now, leaving its next entry
    /// to publish nothing but what is edited before it.
    const fn take(&mut self) -> Entry {
        let published = self.current;
        self.current = Entry::CACHED;
        published
    }
}

/// How much of the processor's translations a flush command discards, as a
/// rank: each one discards everything the ones below it do.
const fn breadth(command: TlbControl) -> u8 {
    match command {
        TlbControl::DoNothing => 0,
        TlbControl::FlushGuestNonGlobal => 1,
        TlbControl::FlushGuest => 2,
        TlbControl::FlushAll => 3,
    }
}

/// The registers `VMLOAD` and `VMSAVE` carry, as a guest left them.
///
/// Read out of the save area they live in, which is the virtual processor's own
/// block whichever block is running; [`Vcpu::vmload_set`] is how one is had.
#[derive(Clone, Copy, Debug)]
pub struct VmloadSet<'a> {
    save: &'a SaveArea,
}

impl<'a> VmloadSet<'a> {
    /// The `FS` segment, hidden base and limit included.
    #[must_use]
    pub const fn fs(&self) -> &'a Segment {
        &self.save.fs
    }

    /// The `GS` segment, hidden base and limit included.
    #[must_use]
    pub const fn gs(&self) -> &'a Segment {
        &self.save.gs
    }
}

/// Reads one of the processor's four hardware breakpoint address registers
/// (`DR0`–`DR3`), returning zero for any out-of-range index.
///
/// # Safety
///
/// Must execute at CPL 0 with host debug breakpoints disabled (which SVM
/// guarantees after `#VMEXIT`).
#[must_use]
pub unsafe fn read_debug_register(register: u8) -> u64 {
    let value: u64;
    // SAFETY: caller guarantees CPL 0 host context where reading DR0..=DR3 is
    // architectural and side-effect free.
    unsafe {
        match register {
            0 => asm!("mov {}, dr0", out(reg) value, options(nomem, nostack, preserves_flags)),
            1 => asm!("mov {}, dr1", out(reg) value, options(nomem, nostack, preserves_flags)),
            2 => asm!("mov {}, dr2", out(reg) value, options(nomem, nostack, preserves_flags)),
            3 => asm!("mov {}, dr3", out(reg) value, options(nomem, nostack, preserves_flags)),
            _ => return 0,
        }
    }
    value
}

/// Writes one of the processor's four hardware breakpoint address registers
/// (`DR0`–`DR3`), ignoring any out-of-range index.
///
/// # Safety
///
/// Must execute at CPL 0 with host `DR7` breakpoints disabled so writing
/// `DR0`–`DR3` cannot trigger a host `#DB`.
pub unsafe fn write_debug_register(register: u8, value: u64) {
    // SAFETY: caller guarantees CPL 0 host context with host DR7 breakpoints
    // disabled, so updating DR0..=DR3 only affects the guest after VMRUN.
    unsafe {
        match register {
            0 => asm!("mov dr0, {}", in(reg) value, options(nomem, nostack, preserves_flags)),
            1 => asm!("mov dr1, {}", in(reg) value, options(nomem, nostack, preserves_flags)),
            2 => asm!("mov dr2, {}", in(reg) value, options(nomem, nostack, preserves_flags)),
            3 => asm!("mov dr3, {}", in(reg) value, options(nomem, nostack, preserves_flags)),
            _ => {}
        }
    }
}

/// Sets, in `map`, both permission bits of every register a guest's own block
/// intercepts: the ones this layer intercepts on its own account, and `msrs`.
///
/// What a map that has to keep every register the guest is answered for out of
/// reach is built from, beside the one [`Vcpu::create`] and
/// [`Vcpu::intercept_msrs`] build — given the same `msrs`, the two intercept
/// the same registers.
pub fn guest_permissions(map: &mut [u8; MSRPM_BYTES], msrs: impl IntoIterator<Item = u32>) {
    intercept(map, INTERCEPTED_MSRS.into_iter().chain(msrs));
}

/// Sets both permission bits of every named register in a permission map.
///
/// An index the map does not cover is skipped: there is no bit for one, and an
/// access to it is intercepted unconditionally anyway.
fn intercept(map: &mut [u8; MSRPM_BYTES], msrs: impl IntoIterator<Item = u32>) {
    for msr in msrs {
        let Some(permission) = msrpm_position(msr) else {
            continue;
        };
        map[permission.read.byte] |= permission.read.mask();
        map[permission.write.byte] |= permission.write.mask();
    }
}

/// Clears the permission bits every named access says to clear.
///
/// The mirror of [`intercept`], direction by direction: a bit stays set
/// unless the access names it, and a register with neither direction named
/// is untouched rather than restored, which is what lets a caller hand back
/// writes alone while keeping reads for itself.
fn passthrough(map: &mut [u8; MSRPM_BYTES], msrs: impl IntoIterator<Item = MsrPassthrough>) {
    for msr in msrs {
        let Some(permission) = msrpm_position(msr.index) else {
            continue;
        };
        if msr.read {
            map[permission.read.byte] &= !permission.read.mask();
        }
        if msr.write {
            map[permission.write.byte] &= !permission.write.mask();
        }
    }
}

/// Which directions of one model-specific register's accesses the guest may
/// make without an exit.
///
/// What [`Vcpu::passthrough_msrs`] is handed, one of these per register. The
/// two directions are apart rather than a pair of registers because a
/// register can be safe to write and not to read — the interrupt controller's
/// command is exactly one, and its acknowledgement exactly the other.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MsrPassthrough {
    /// The register's index.
    pub index: u32,
    /// Reads reach the register without an exit.
    pub read: bool,
    /// Writes reach it without one.
    pub write: bool,
}

impl MsrPassthrough {
    /// An access with both directions handed to the guest.
    #[must_use]
    pub const fn both(index: u32) -> Self {
        Self {
            index,
            read: true,
            write: true,
        }
    }

    /// An access with only writes handed to the guest.
    #[must_use]
    pub const fn writes(index: u32) -> Self {
        Self {
            index,
            read: false,
            write: true,
        }
    }

    /// An access with only reads handed to the guest.
    #[must_use]
    pub const fn reads(index: u32) -> Self {
        Self {
            index,
            read: true,
            write: false,
        }
    }
}

/// The narrowest way this processor can discard one guest's translations.
///
/// Flushing by identifier throws away this guest's and nothing else's. A
/// processor without it has only the instrument that discards every translation
/// on the machine, the host's included — enormously more expensive, and still
/// correct, which is what makes it the fallback rather than a refusal.
///
/// Answered from the feature set this processor was found to have rather than
/// asked again: it is fixed for the life of the machine, and the entry path is
/// no place to be re-deriving a constant.
const fn flush_command(features: SvmFeatures) -> TlbControl {
    if features.contains(SvmFeatures::FLUSH_BY_ASID) {
        TlbControl::FlushGuest
    } else {
        TlbControl::FlushAll
    }
}

/// Bits of an encoded register number that name a register.
///
/// Every field the architecture reports an intercepted instruction's operand in
/// is four bits wide, so a wider value is not a register that this does not
/// know about — it is bits that were never part of the number.
const NUMBER: u8 = 0xF;

/// The task-priority register, whose software writes must reach the model.
const CR8_WRITE: ExitCode = ExitCode::write_control_register(8);

/// The page-table base register, whose every write shows which address space
/// the guest is about to run in.
const CR3_WRITE: ExitCode = ExitCode::write_control_register(3);

/// The `CPUID` leaf whose accumulator result is the processor's signature,
/// which is what reset leaves in the data register.
const FEATURE_LEAF: u32 = 1;

const _: () = {
    let mut index = 0;
    while index < AUXILIARY_BLOCKS {
        assert!(
            AuxiliarySlot::ALL[index] as usize == index,
            "every auxiliary slot is the place its position names",
        );
        index += 1;
    }
};
const _: () = assert!(
    RSP == 4 && RAX == 0,
    "the two registers the hardware carries are the ones the save area holds",
);
const _: () = assert!(
    RAX & NUMBER == RAX && RSP & NUMBER == RSP,
    "both must survive the mask, or the arms testing for them are unreachable",
);
const _: () = {
    let mut index = 0;
    while index < INTERCEPTED_MSRS.len() {
        assert!(
            msrpm_position(INTERCEPTED_MSRS[index]).is_some(),
            "every register this layer intercepts must have a bit in the permission map",
        );
        index += 1;
    }
};

#[cfg(test)]
mod tests {
    //! The permission-map edits are pure functions of the map and the named
    //! registers, and they are the edits that decide, bit by bit, what a
    //! guest reaches without the hypervisor hearing — so both directions are
    //! asserted here rather than trusted.

    use processor::SvmFeatures;
    use svm::{
        CleanBits, ControlArea, ExitCode,
        avic::AvicPhysicalTable,
        control::NestedPagingControl,
        intercept::{InterceptBitmap, TlbControl},
        permissions::{MSRPM_BYTES, msrpm_position},
    };
    use x86_64::PhysAddr;

    use super::{
        AuxiliarySlot, BlockId, CR8_WRITE, Entries, Entry, MsrPassthrough, intercept,
        intercept_task_priority, passthrough,
    };
    use crate::invalid::{self, AvicField, AvicLimits, Invalid};

    /// A register the map covers, and one every test here uses.
    const REGISTER: u32 = 0x808;

    /// The two permission bits of `register`, read out of `map`.
    fn bits(map: &[u8; MSRPM_BYTES], register: u32) -> (bool, bool) {
        let permission = msrpm_position(register).expect("the tests use a covered register");
        (
            map[permission.read.byte] & permission.read.mask() != 0,
            map[permission.write.byte] & permission.write.mask() != 0,
        )
    }

    #[test]
    fn task_priority_interception_changes_only_its_write_bit() {
        let other = InterceptBitmap::EMPTY
            .with(ExitCode::read_control_register(8))
            .with(ExitCode::write_control_register(3))
            .with(ExitCode::write_debug_register(7))
            .with(ExitCode::CPUID)
            .with(ExitCode::VMRUN);
        let mut control = ControlArea::zeroed();
        control.set_intercept_bitmap(other);
        assert!(intercept_task_priority(&mut control, true));
        assert_eq!(control.intercept_bitmap(), other.with(CR8_WRITE));
        assert!(!intercept_task_priority(&mut control, true));
        assert!(intercept_task_priority(&mut control, false));
        assert_eq!(control.intercept_bitmap(), other);
        assert!(!intercept_task_priority(&mut control, false));
    }

    #[test]
    fn planned_hardware_delivery_still_checks_every_other_arming_rule() {
        let mut control = ControlArea::zeroed();
        control.nested_paging = NestedPagingControl::new().with_enabled(true);
        control.avic_apic_bar = 0xFEE0_0000;
        control.avic_backing_page = 0x1000;
        control.avic_logical_table = 0x2000;
        control.avic_physical_table = AvicPhysicalTable::new().with_address(PhysAddr::new(0x3000));
        let limits = AvicLimits::of(SvmFeatures::AVIC);
        intercept_task_priority(&mut control, true);
        assert_eq!(
            invalid::arming(&control, false, 0, 48, limits),
            Some(Invalid::AvicCr8Intercepted)
        );
        let mut planned = control;
        intercept_task_priority(&mut planned, false);
        assert_eq!(invalid::arming(&planned, false, 0, 48, limits), None);
        assert!(control.intercept_bitmap().intercepts(CR8_WRITE));
        planned.avic_backing_page = 0;
        assert_eq!(
            invalid::arming(&planned, false, 0, 48, limits),
            Some(Invalid::AvicPointerZero {
                field: AvicField::BackingPage,
            })
        );
    }

    #[test]
    fn intercepting_sets_both_directions() {
        let mut map = [0; MSRPM_BYTES];
        intercept(&mut map, [REGISTER]);
        assert_eq!(bits(&map, REGISTER), (true, true));
        // And sets nothing beside the registers it was given.
        assert_eq!(bits(&map, REGISTER + 1), (false, false));
    }

    #[test]
    fn passing_an_access_through_clears_exactly_the_directions_it_names() {
        let mut map = [0; MSRPM_BYTES];
        intercept(&mut map, [REGISTER]);
        // Writes alone leave the read bit standing.
        passthrough(&mut map, [MsrPassthrough::writes(REGISTER)]);
        assert_eq!(bits(&map, REGISTER), (true, false));
        // Both directions leave nothing of the pair.
        passthrough(&mut map, [MsrPassthrough::both(REGISTER)]);
        assert_eq!(bits(&map, REGISTER), (false, false));
    }

    #[test]
    fn intercepting_after_a_passthrough_restores_the_interception_whole() {
        let mut map = [0; MSRPM_BYTES];
        intercept(&mut map, [REGISTER]);
        passthrough(&mut map, [MsrPassthrough::both(REGISTER)]);
        intercept(&mut map, [REGISTER]);
        assert_eq!(bits(&map, REGISTER), (true, true));
    }

    #[test]
    fn a_register_the_map_does_not_cover_is_skipped_in_either_direction() {
        let mut map = [0; MSRPM_BYTES];
        passthrough(&mut map, [MsrPassthrough::both(0xC002_0000)]);
        intercept(&mut map, [0xC002_0000]);
        // Nothing to assert but survival: both calls must leave the map
        // untouched rather than reaching past its end.
        assert_eq!(map, [0; MSRPM_BYTES]);
    }

    /// An auxiliary block, as `create_auxiliary` would name the first one.
    const FIRST: BlockId = BlockId::Auxiliary(AuxiliarySlot::First);

    #[test]
    fn each_block_publishes_only_what_was_done_to_it() {
        let mut entries = Entries::new(TlbControl::FlushGuest);
        entries.added(FIRST);
        // Neither has been seen by the processor, so both say so on first entry.
        assert_eq!(entries.take(), Entry::UNSEEN);
        entries.select(FIRST);
        assert_eq!(entries.take(), Entry::UNSEEN);

        entries.soil(FIRST, CleanBits::INTERRUPT);
        entries.flush_block(FIRST, TlbControl::FlushGuest);
        entries.soil(BlockId::Primary, CleanBits::SEGMENTS);
        let published = entries.take();
        assert_eq!(
            published.clean,
            CleanBits::ALL_CACHED.soil(CleanBits::INTERRUPT)
        );
        assert_eq!(published.tlb, TlbControl::FlushGuest);
        // Consumed by that entry.
        assert_eq!(entries.take(), Entry::CACHED);

        // The primary's edit waited for the primary's entry.
        entries.select(BlockId::Primary);
        assert_eq!(
            entries.take(),
            Entry {
                clean: CleanBits::ALL_CACHED.soil(CleanBits::SEGMENTS),
                tlb: TlbControl::DoNothing,
            }
        );
    }

    #[test]
    fn choosing_a_block_keeps_what_each_block_owes() {
        let mut entries = Entries::new(TlbControl::FlushGuest);
        entries.added(FIRST);
        entries.soil(BlockId::Primary, CleanBits::ASID);
        entries.select(FIRST);
        entries.select(FIRST);
        entries.select(BlockId::Primary);
        assert_eq!(entries.take().clean, CleanBits::nothing_cached());
        entries.select(FIRST);
        assert_eq!(entries.take(), Entry::UNSEEN);
    }

    #[test]
    fn a_flush_of_the_guest_is_its_own_until_a_block_is_added() {
        let mut entries = Entries::new(TlbControl::FlushGuest);
        entries.flush(BlockId::Primary);
        assert_eq!(entries.take().tlb, TlbControl::FlushGuest);

        entries.added(FIRST);
        entries.flush(BlockId::Primary);
        assert_eq!(entries.take().tlb, TlbControl::FlushAll);
        entries.select(FIRST);
        entries.flush(FIRST);
        assert_eq!(entries.take().tlb, TlbControl::FlushAll);
    }

    #[test]
    fn a_flush_owed_is_never_narrowed() {
        let mut entries = Entries::new(TlbControl::FlushGuest);
        entries.added(FIRST);
        entries.select(FIRST);
        entries.flush(FIRST);
        entries.flush_block(FIRST, TlbControl::FlushGuestNonGlobal);
        assert_eq!(entries.take().tlb, TlbControl::FlushAll);

        entries.flush_block(FIRST, TlbControl::FlushGuestNonGlobal);
        entries.flush_block(FIRST, TlbControl::FlushGuest);
        entries.flush_block(FIRST, TlbControl::DoNothing);
        assert_eq!(entries.take().tlb, TlbControl::FlushGuest);
    }

    #[test]
    fn without_flush_by_identifier_every_flush_is_everything() {
        let mut entries = Entries::new(TlbControl::FlushAll);
        entries.flush(BlockId::Primary);
        assert_eq!(entries.take().tlb, TlbControl::FlushAll);
        for command in [TlbControl::FlushGuest, TlbControl::FlushGuestNonGlobal] {
            entries.flush_block(BlockId::Primary, command);
            assert_eq!(entries.take().tlb, TlbControl::FlushAll);
        }
        entries.flush_block(BlockId::Primary, TlbControl::DoNothing);
        assert_eq!(entries.take().tlb, TlbControl::DoNothing);
    }
}
