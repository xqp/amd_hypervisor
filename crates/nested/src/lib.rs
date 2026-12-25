//! A guest that runs guests of its own.
//!
//! The guest this hypervisor runs may be a hypervisor itself: it executes
//! `VMRUN` with a control block of its own making, and expects its own guests
//! to run and to come back to it as the architecture describes. The hardware
//! can only run one level of that, so this crate is where the levels meet —
//! what the guest is told the extension can do, the registers it programs the
//! extension through, and for every exit of a guest's guest, whose exit it is.
//!
//! # Shape
//!
//! - [`Nested`] is one processor's share of all of it: the guest's registers
//!   for the extension on that processor, and what it was told.
//! - [`advertise`] is the guest's view of the extension: which features it is
//!   told of, and the `CPUID` answers that tell it.
//! - [`virtual_svm`] is the extension's model-specific registers as the guest
//!   programs them, with the faults the architecture gives a wrong write.
//! - [`route`] decides, for an exit of a guest's guest, whether it goes to the
//!   guest, stays with this hypervisor, or needs a closer look — one bit test,
//!   from a table composed when the guest's guest is entered.
//! - [`asid`] is how the address-space identifiers the guest hands its own
//!   guests become identifiers the processor tags translations with.
//! - [`compose`] is what a leaf of the tables composed for a guest's guest may
//!   say, out of the guest's tables and this hypervisor's.
//! - [`svm_insn`] performs the extension's instructions the guest executes
//!   where the processor does not, `VMRUN` among them.
//! - [`slot`] is the blocks this processor runs the guest's guests with, each
//!   remembering which block of the guest's it was built from.
//! - [`merge`] builds one of those blocks out of the guest's.
//! - [`branch`] is how the guest's guest's branch records are held: its own, or
//!   shared with the guest's.
//! - [`tree`] is the tree of nested tables composed for a guest's guest the
//!   guest runs with nested paging of its own.
//! - [`permissions`] is the register permission map those blocks run with.
//! - [`reflect`] hands an exit of a guest's guest to the guest.
//! - [`recall`] is the guest's answers to its guest's `CPUID`, remembered so
//!   that a question the guest has answered is not asked of it again.
//! - [`npf`] answers the nested page faults of a guest's guest the guest runs
//!   with nested paging of its own.
//! - [`events`] is what a guest's guest is owed, and what the guest is owed
//!   while its guest runs.
//! - [`handle`] decides what the exits of a guest's guest this hypervisor
//!   answers are owed.
//! - [`census`] counts those exits, and where each went.
//!
//! Which of the two levels the processor is running — the guest, or one of its
//! guests in one of the slots — is [`Nested::inner`], and it is the first
//! thing every exit asks.
//! - [`validate`] is every rule a control block of the guest's has to keep for
//!   its guest to be entered.
//!
//! Every module but [`svm_insn`], [`slot`] and [`recall`] is a pure function
//! of its inputs: nothing there reads a register, touches a control block or
//! allocates. Which is what lets every rule be tested on the host where the
//! rest of the hypervisor cannot run.

#![no_std]

pub mod advertise;
pub mod asid;
pub mod branch;
pub mod census;
pub mod compose;
pub mod events;
pub mod handle;
pub mod merge;
pub mod npf;
pub mod permissions;
pub mod recall;
pub mod reflect;
pub mod route;
pub mod slot;
pub mod svm_insn;
pub mod tree;
pub mod validate;
pub mod virtual_svm;
mod vmrun;

use core::cell::Cell;

use emulate::EmulateError;
use memory::{MemoryError, NestedTables, Remembered};
use paging::{DirectMap, Frames, PagingError};
use partition::{Partition, PartitionError};
use processor::SvmFeatures;
use svm::{CleanBits, ControlArea, ExitCode, intercept::Intercepts2Flags};
use thiserror::Error;
use vcpu::{AuxiliarySlot, AvicLimits, BlockId, Invalid, Limits, Vcpu, VcpuError};
use vlapic::VlapicError;

use crate::{
    advertise::Advertised,
    asid::AsidMap,
    census::{Counts, NestedCensus},
    merge::AddressSpaces,
    permissions::MsrMap,
    route::Routed,
    slot::{Maps, Slot, Slots},
    virtual_svm::{Fault, VirtualSvm},
};

/// One processor's share of a guest that runs guests of its own.
///
/// Per processor because everything it holds is: the extension's registers are
/// per processor on any machine, and so are the blocks its guests are run
/// with, and this processor's exit loop is the only thing that reads or writes
/// either — so nothing here is shared, and nothing needs a lock.
#[derive(Debug)]
pub struct Nested {
    svm: VirtualSvm,
    view: Advertised,
    asids: AsidMap,
    /// What the guest's control blocks are judged against: the machine it is
    /// shown.
    limits: Limits,
    slots: Slots,
    /// What a control block of the guest's is reached through once it has
    /// been found.
    window: DirectMap,
    /// Every register this hypervisor answers for the guest, which no guest
    /// of the guest's may reach unless the guest asked for it to be.
    l0_msrs: &'static MsrMap,
    /// Which level the next entry runs.
    level: Level,
    /// What the guest's `VMRUN` that is running its guest left behind.
    host: Host,
    /// Whether the return-address predictor is emptied whenever the processor
    /// goes from one level to the other.
    clear_rap: bool,
    /// Whether the machine lets a guest execute the broadcast invalidations
    /// only where its block says so, rather than always.
    invlpgb: bool,
    /// Whether an `INIT` or a non-maskable interrupt is held for the guest's
    /// global interrupt flag, which keeps its `STGI` intercepted to say when
    /// the flag is set.
    event_held: bool,
    /// How many times this processor has gone from one level to the other, or
    /// been reset: what ends a monitor the running guest armed, as any far
    /// control transfer between its `MONITOR` and its `MWAIT` ends one.
    transfers: u64,
    /// Whether the writes of `CR3` of the guest's guests on this processor are
    /// intercepted so that the address spaces they load are seen.
    address_spaces: AddressSpaces,
    /// L0 hardware-breakpoint kprobe state mirrored onto L2 VMCBs and stripped
    /// on reflection back into L1.
    kprobe: KprobeState,
    /// The counts of the guest's guests' exits on this processor.
    census: NestedCensus,
    /// What this processor found to be ordinary memory of the guest's while
    /// walking the nested tables the guest keeps for its guests.
    remembered: Remembered,
    /// What [`vlapic::news`] read when the guest's controller last had no
    /// interrupt the guest would take, while the guest's guest ran: the same
    /// answer for as long as it reads the same. Forgotten whenever the guest
    /// runs, which changes what its controller holds back without a word.
    ///
    /// A cell, because the question is asked by the decisions about the
    /// guest's guest's entries, which only read everything else.
    quiet: Cell<Option<u32>>,
}

/// L0 hardware-breakpoint kprobe interception and reflection masks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct KprobeState {
    /// Whether L0 kprobes are armed for the guest's guests.
    active: bool,
    /// `DR7` bitmask owned by L0 kprobes (stripped when reflecting to L1).
    dr7_mask: u64,
    /// `DR6` `B0`–`B3` bitmask owned by L0 kprobes (stripped when reflecting to
    /// L1).
    l0_slots: u8,
}

/// What a guest's `VMRUN` leaves to be restored when it ends that its own
/// block does not hold, because nothing in the guest's own block changes
/// while its guest runs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Host {
    /// The block's address, as the guest named it in the accumulator.
    vmcb12: u64,
    /// Where the guest resumes, after its `VMRUN`.
    next_rip: u64,
    /// Whether the guest single-steps its `VMRUN`: its trap flag was set, so a
    /// debug exception is owed once the instruction completes — until the
    /// guest's first entry after its guest exits to it takes it.
    stepped: bool,
}

/// Which of the two levels of guest the processor runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    /// The guest itself, with its own block.
    Guest,
    /// One of the guest's guests, with the block of this slot.
    Inner(AuxiliarySlot),
}

impl Nested {
    /// This processor's share of `partition`, before the guest has touched any
    /// of it, for the guest `vcpu` runs.
    ///
    /// The guest's view of the extension is the same on every processor,
    /// because it is cut down from the machine's own and from the block of
    /// identifiers the partition set aside — so each processor computes the
    /// same one, and none has to be told it by another. What is this
    /// processor's own is the blocks its guest's guests are run with, which are
    /// added to `vcpu` here, out of `frames` and reached through `window`: they
    /// are needed at the guest's first `VMRUN`, which is no place to allocate.
    ///
    /// `l0_msrs` is the permission map intercepting every register this
    /// hypervisor answers for the guest, which every processor shares.
    /// `allowed` restricts the nested-SVM extensions advertised to the guest;
    /// each bit is intersected with the host's own capabilities and with the
    /// dependencies enforced by [`Advertised::with_features`].
    ///
    /// # Errors
    ///
    /// [`NestedError::NoSvm`] on a processor without the extension,
    /// [`NestedError::NoAsids`] for a partition that set no identifiers aside
    /// for its guest's guests, [`NestedError::AsidBlock`] for a block that
    /// leaves the guest no identifier to give one, and [`NestedError::Vcpu`] if
    /// `vcpu` cannot be given the blocks.
    pub fn new(
        partition: &Partition,
        vcpu: &mut Vcpu,
        frames: &mut Frames,
        window: DirectMap,
        l0_msrs: &'static MsrMap,
        allowed: SvmFeatures,
    ) -> Result<Self, NestedError> {
        let machine = processor::svm().ok_or(NestedError::NoSvm)?;
        let block = partition.l2_asids().ok_or(NestedError::NoAsids)?;
        let asids = AsidMap::new(partition.asid().number(), block.base(), block.count()).ok_or(
            NestedError::AsidBlock {
                base: block.base(),
                count: block.count(),
            },
        )?;
        // This machine, but for what the guest is not told of: no hardware
        // interrupt delivery, the broadcast invalidation's extra operands
        // announced by a register of the extension's leaf the guest reads as
        // zero, and only the identifiers it was given.
        let host = Limits::host(machine);
        let limits = Limits {
            avic: AvicLimits {
                avic: false,
                x2avic: None,
            },
            efer: host.efer & !processor::registers::ENHANCED_TLBI,
            asids: asids.advertised(),
            ..host
        };
        Ok(Self {
            svm: VirtualSvm::new(),
            view: Advertised::with_features(
                &machine,
                asids.advertised(),
                partition.composing().is_some(),
                allowed,
            ),
            asids,
            limits,
            slots: Slots::create(vcpu, frames, window)?,
            window,
            l0_msrs,
            level: Level::Guest,
            host: Host::default(),
            // Only where the predictor keeps a guest's predictions apart from
            // its host's: both levels run as guests here, and that separation
            // is the guest's on a machine of its own.
            clear_rap: processor::features().contains(processor::Features::ERAPS),
            invlpgb: machine
                .features
                .contains(processor::SvmFeatures::INVLPGB_TLBSYNC),
            event_held: false,
            transfers: 0,
            address_spaces: AddressSpaces::Native,
            kprobe: KprobeState::default(),
            census: NestedCensus::new(),
            remembered: Remembered::new(),
            quiet: Cell::new(None),
        })
    }

    /// The guest's nested tables for its guest in `slot`, where the guest
    /// runs that guest with nested paging of its own — which is what that
    /// guest's own addresses are translated by, before the guest's memory.
    #[must_use]
    pub const fn tables(&self, slot: AuxiliarySlot) -> Option<NestedTables> {
        match self.slots.slot(slot).paging() {
            Some(paging) => Some(paging.tables),
            None => None,
        }
    }

    /// The nested tables of the guest's for whichever of its guests is
    /// running on this processor with nested paging of the guest's, or `None`
    /// while the guest itself runs or its guest runs without.
    #[must_use]
    pub const fn running(&self) -> Option<NestedTables> {
        match self.level {
            Level::Guest => None,
            Level::Inner(slot) => self.tables(slot),
        }
    }

    /// The counts of the guest's guests' exits on this processor.
    pub const fn census(&mut self) -> &mut NestedCensus {
        &mut self.census
    }

    /// Everything counted of the guest's guests' exits since this processor
    /// started.
    #[must_use]
    pub const fn counts(&self) -> &Counts {
        self.census.lifetime()
    }

    /// What this processor keeps for the guest's guest it runs in `slot`.
    #[must_use]
    pub const fn slot(&self, slot: AuxiliarySlot) -> &Slot {
        self.slots.slot(slot)
    }

    /// Which level the next entry runs.
    #[must_use]
    pub const fn level(&self) -> Level {
        self.level
    }

    /// The slot whose block the processor runs the guest's guest with, or
    /// `None` while it runs the guest itself.
    ///
    /// Asked first by every exit, because an exit of the guest's guest is
    /// answered by a different path from start to finish.
    #[must_use]
    pub const fn inner(&self) -> Option<AuxiliarySlot> {
        match self.level {
            Level::Guest => None,
            Level::Inner(slot) => Some(slot),
        }
    }

    /// How many times this processor has gone from one level to the other —
    /// into a guest's guest at the guest's `VMRUN`, or back to the guest with
    /// one of its guest's exits — or been reset. Wraps.
    ///
    /// A monitor the running guest armed under one count is disarmed under
    /// any other, because each of those is a far control transfer of the
    /// processor the guest believes it has, and one between a `MONITOR` and
    /// its `MWAIT` ends the monitor event pending state.
    #[must_use]
    pub const fn transfers(&self) -> u64 {
        self.transfers
    }

    /// Says whether the writes of `CR3` of the guest's guests on this
    /// processor are intercepted, so that the address spaces they load are
    /// seen, for every block built from here on and for the block of the
    /// guest's guest running now, if one is, from its next entry.
    ///
    /// Intercepted, a write the guest asked to be told of still goes to the
    /// guest; one it did not is this hypervisor's to perform, as
    /// [`Answer::AddressSpace`](handle::Answer::AddressSpace).
    pub fn intercept_address_space_loads(&mut self, vcpu: &mut Vcpu, intercepted: bool) {
        let followed = if intercepted {
            AddressSpaces::Followed
        } else {
            AddressSpaces::Native
        };
        if self.address_spaces == followed {
            return;
        }
        self.address_spaces = followed;
        let Level::Inner(slot) = self.level else {
            return;
        };
        let held = self.slots.slot(slot);
        if vcpu.selected() != held.block() {
            return;
        }
        let before = vcpu.control().intercept_bitmap();
        let after = if intercepted {
            before.union(route::ADDRESS_SPACE_LOADS)
        } else {
            before
                .difference(route::ADDRESS_SPACE_LOADS)
                .union(route::ADDRESS_SPACE_LOADS.intersection(held.route().reflected()))
        };
        if after != before {
            vcpu.control_mut().set_intercept_bitmap(after);
            vcpu.soil(CleanBits::INTERCEPTS);
        }
    }

    /// Selects whether L0 hardware-breakpoint kprobes (`#DB` and `DR0`–`DR7`)
    /// are intercepted for the guest's guests on this processor, and records
    /// the L0 `DR7`/`DR6` masks stripped on reflection into L1.
    pub fn intercept_kprobe(&mut self, vcpu: &mut Vcpu, active: bool, dr7_mask: u64, l0_slots: u8) {
        self.kprobe.dr7_mask = dr7_mask;
        self.kprobe.l0_slots = l0_slots;
        if self.kprobe.active == active {
            return;
        }
        self.kprobe.active = active;
        let Level::Inner(slot) = self.level else {
            return;
        };
        let held = self.slots.slot(slot);
        if vcpu.selected() != held.block() {
            return;
        }
        let before = vcpu.control().intercept_bitmap();
        let after = if active {
            before.union(route::KPROBE_INTERCEPTS)
        } else {
            before
                .difference(route::KPROBE_INTERCEPTS)
                .union(route::KPROBE_INTERCEPTS.intersection(held.route().reflected()))
        };
        if after != before {
            vcpu.control_mut().set_intercept_bitmap(after);
            vcpu.soil(CleanBits::INTERCEPTS);
        }
    }

    /// Whether the guest's control block for `slot` asked to be told of `code`.
    #[must_use]
    pub fn reflects(&self, slot: AuxiliarySlot, code: ExitCode) -> bool {
        self.slots.slot(slot).route().reflects(code)
    }

    /// What an exit reporting `code` from the guest's guest in `slot` is
    /// owed, decided by the route its block was built with and before any
    /// other work for the exit.
    #[must_use]
    #[expect(
        clippy::inline_always,
        reason = "taken on every exit of a guest's guest, in the exit loop's own frame"
    )]
    #[inline(always)]
    pub fn route(&self, slot: AuxiliarySlot, code: ExitCode) -> Routed {
        route::route(self.slots.slot(slot).route(), code)
    }

    /// The permission maps the guest's guest whose block has `control` runs
    /// with in `slot`: those the slot last built where nothing they were built
    /// from has changed, and built afresh otherwise.
    ///
    /// # Errors
    ///
    /// [`NestedError`] if the guest's memory or the slot's pages could not be
    /// reached.
    pub fn maps(
        &mut self,
        partition: &Partition,
        slot: AuxiliarySlot,
        control: &ControlArea,
    ) -> Result<Maps, NestedError> {
        self.slots
            .slot_mut(slot)
            .maps(self.window, partition, control, self.l0_msrs)
    }

    /// The guest's copies of the extension's registers on this processor.
    #[must_use]
    pub const fn svm(&self) -> &VirtualSvm {
        &self.svm
    }

    /// The same, for an access that writes one of them.
    ///
    /// Not the extended feature register's enable bit, whose write moves more
    /// than the register: that is [`Nested::write_efer`].
    pub const fn svm_mut(&mut self) -> &mut VirtualSvm {
        &mut self.svm
    }

    /// The extended feature register bits the guest's processor implements.
    #[must_use]
    pub const fn efer_mask(&self) -> u64 {
        self.limits.efer
    }

    /// Records the enable bit of a write of the extended feature register, and
    /// moves the intercepts that follow it.
    ///
    /// # Errors
    ///
    /// [`Fault`] where the processor faults the write, which leaves both the
    /// bit and the intercepts as they were.
    pub fn write_efer(&mut self, vcpu: &mut Vcpu, value: u64) -> Result<(), Fault> {
        self.svm.write_efer(value)?;
        self.intercept(vcpu);
        Ok(())
    }

    /// What the guest is told the extension can do.
    #[must_use]
    pub const fn view(&self) -> &Advertised {
        &self.view
    }

    /// How the identifiers the guest hands its guests map onto the processor's.
    #[must_use]
    pub const fn asids(&self) -> AsidMap {
        self.asids
    }

    /// Puts this processor's share back the way a processor coming out of reset
    /// has it, which is what `INIT` and a startup message leave — the global
    /// interrupt flag set wherever it is kept, and the guest's own block
    /// intercepting what an extension that is not enabled has to.
    ///
    /// A processor reset while it ran a guest's guest is the guest's processor
    /// reset: its own block is the one entered next, and no block of the
    /// guest's is believed any more, because the guest that wrote them has
    /// been reset with it.
    ///
    /// # Errors
    ///
    /// [`VcpuError`] if the guest's own block could not be selected again.
    pub fn reset(&mut self, vcpu: &mut Vcpu, partition: &Partition) -> Result<(), VcpuError> {
        vcpu.select(BlockId::Primary)?;
        self.level = Level::Guest;
        self.transfers = self.transfers.wrapping_add(1);
        self.slots.forget(vcpu, partition);
        self.svm.reset();
        self.event_held = false;
        self.host.stepped = false;
        self.quiet.set(None);
        self.set_gif(vcpu, true);
        self.intercept(vcpu);
        Ok(())
    }

    /// Takes the single step's debug exception the guest is owed for a
    /// `VMRUN` that completed when its guest exited to it, answering whether it
    /// was owed — for the guest's own events to raise, after the instruction.
    pub const fn take_step(&mut self) -> bool {
        core::mem::replace(&mut self.host.stepped, false)
    }

    /// Records whether an `INIT`, or a non-maskable interrupt the processor
    /// cannot hold itself, is held for the guest's global interrupt flag, and
    /// keeps the guest's `STGI` intercepted while one is: where the guest's own
    /// block keeps the flag the instruction otherwise sets it without an exit,
    /// and nothing would say the event can be taken.
    pub fn hold_event(&mut self, vcpu: &mut Vcpu, held: bool) {
        if self.event_held == held {
            return;
        }
        self.event_held = held;
        self.intercept(vcpu);
    }

    /// Brings the guest's own block's intercepts of the extension's
    /// instructions into line with whether the guest has enabled it.
    ///
    /// Where the processor runs an instruction for the guest without an exit,
    /// it runs it whatever the guest's enable bit says — the bit the processor
    /// sees is the one it insists on, not the guest's. So the instruction is
    /// intercepted exactly while the guest's own bit is clear, where it is an
    /// invalid opcode only this hypervisor can raise, and runs without an exit
    /// once the guest has enabled the extension. An instruction the processor
    /// cannot run for the guest stays intercepted whatever the bit says.
    ///
    /// Two pairs are run for the guest that way: `VMLOAD` and `VMSAVE` where
    /// the guest's block has their virtualization on, and `STGI` and `CLGI`
    /// where it has its own global interrupt flag — but for `STGI` while an
    /// event is held for that flag.
    fn intercept(&self, vcpu: &mut Vcpu) {
        let control = vcpu.primary_control();
        let mut run = Intercepts2Flags::empty();
        if control.virtualization_control.vmsave_vmload() {
            run |= Intercepts2Flags::VMLOAD | Intercepts2Flags::VMSAVE;
        }
        if control.interrupt_control.virtual_gif_enable() {
            run |= Intercepts2Flags::STGI | Intercepts2Flags::CLGI;
        }
        if run.is_empty() {
            return;
        }
        let held = if self.event_held {
            run.intersection(Intercepts2Flags::STGI)
        } else {
            Intercepts2Flags::empty()
        };
        let intercepts = if self.svm.enabled() {
            control
                .intercept_2
                .without_flags(run.difference(held))
                .with_flags(held)
        } else {
            control.intercept_2.with_flags(run)
        };
        if intercepts == control.intercept_2 {
            return;
        }
        vcpu.primary_control_mut().intercept_2 = intercepts;
        vcpu.soil_block(BlockId::Primary, CleanBits::INTERCEPTS);
    }
}

/// Why a processor's share of a guest running guests of its own could not be
/// set up.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum NestedError {
    /// An IOIO exit did not identify one architectural operand width.
    #[error("the port exit has an invalid operand width")]
    InvalidIoExit,
    /// The processor has no virtualization extension to show the guest.
    #[error("this processor has no virtualization extension to show the guest")]
    NoSvm,
    /// The partition set no identifiers aside for the guest's guests.
    #[error("the partition set no address space identifiers aside for the guest's guests")]
    NoAsids,
    /// The identifiers set aside leave the guest none to give a guest.
    #[error("{count} address space identifiers from {base} leave the guest none to give a guest")]
    AsidBlock {
        /// The first identifier of the block.
        base: u32,
        /// How many it holds.
        count: u32,
    },
    /// The guest's memory could not be reached for a reason that has nothing to
    /// do with what the guest named.
    #[error(transparent)]
    Memory(#[from] MemoryError),
    /// An instruction of the guest's guest could not be decoded where its
    /// length had to be known.
    #[error(transparent)]
    Emulate(#[from] EmulateError),
    /// The guest's memory could not be described.
    #[error(transparent)]
    Partition(#[from] PartitionError),
    /// The guest's own interrupt controller could not be reached where its
    /// guest's access was answered out of it.
    #[error(transparent)]
    Vlapic(#[from] VlapicError),
    /// The guest's virtual processor could not be given the blocks its guests
    /// run with, or could not be switched between them.
    #[error(transparent)]
    Vcpu(#[from] VcpuError),
    /// A page this hypervisor reaches on the guest's behalf is outside the
    /// window onto physical memory.
    #[error(transparent)]
    Paging(#[from] PagingError),
    /// The block built for a guest's guest breaks one of the processor's
    /// rules, which is a mistake of this hypervisor's rather than anything the
    /// guest wrote.
    #[error("the block built for the guest's guest would be refused: {0}")]
    Built(Invalid),
    /// The guest asked for nested paging of its own for its guest, and there
    /// are no composed tables to run that guest on.
    #[error("the guest's guest asks for nested paging, and nothing composes tables for it")]
    Uncomposed,
    /// A control block of the guest's was to be reached past its end.
    #[error("{bytes} bytes at {offset:#x} are not inside a control block")]
    OutsideBlock {
        /// Where in the block the bytes were to start.
        offset: usize,
        /// How many there were.
        bytes: usize,
    },
}
