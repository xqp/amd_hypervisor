//! The control blocks a guest's guests are run with, one for each control
//! block of the guest's own this processor has entered lately.
//!
//! The guest builds a control block for each guest of its own, and the
//! processor cannot be handed one: what it runs is a block this hypervisor
//! builds from the guest's. Those are kept here, a few per processor, each
//! remembering which block of the guest's it was last built from — because the
//! processor caches a block by its physical address, and a block that goes on
//! being built from the same block of the guest's is one whose cache stays
//! worth keeping. A guest that runs several guests on one of its processors
//! alternates between their blocks, and one cached block would be rebuilt from
//! nothing at every switch.
//!
//! # Where the guest's block is
//!
//! The guest names its block by an address it calls physical, which is looked
//! up once in the guest's memory: only ordinary memory of the guest's, which
//! it may read and write, can hold one. What the lookup found is kept with the
//! number of times the description of the guest's memory had been made
//! stricter, so that it is believed for exactly as long as nothing could have
//! made it false.
//!
//! # The permission maps
//!
//! Each slot has a register permission map of its own, composed out of the
//! guest's map and what this hypervisor intercepts for the guest
//! ([`crate::permissions`]). The guest's port permission map is handed to the
//! processor as it is wherever it is ordinary memory of the guest's, because
//! nothing of this hypervisor's goes in it — and an edit the guest makes to it
//! then takes effect as on a machine of its own. Where it is not, what the
//! guest would read there is copied into pages the slot has for it.
//!
//! Composing a register map reads two pages of the guest's and writes two —
//! a thousand and more memory operations on every entry — so the maps are
//! built again only when building them would give something else. The pages
//! of the guest's register map are held for what they say, which makes every
//! write to them reported ([`npt::nested`]), and the maps a slot built are
//! kept with the count of those writes and of what the guest's memory has
//! been made stricter in: while both read the same, the guest names the same
//! maps, and its port map was found where it can be handed over as it is, the
//! maps are what they were. A copied port map with a guest source is copied
//! again at every entry, because not every change to its source is reported.
//! A map containing only this hypervisor's required ports is immutable and
//! kept against the partition's port-permission generation. What a slot holds
//! outlasts the block of the guest's it was built for, because what it
//! depends on is the guest's maps alone.

use memory::MemoryError;
use npt::nested::Held;
use paging::{DirectMap, Frames};
use partition::Partition;
use svm::{
    CleanBits, ControlArea, Event, PAGE_BYTES, Vmcb, VmcbPlace, VmcbView,
    intercept::{InterceptBitmap, Intercepts1},
    permissions::{IOPM_BYTES, IoMap, MAP_ALIGN},
};
use vcpu::{AUXILIARY_BLOCKS, AuxiliarySlot, BlockId, Vcpu};
use x86_64::PhysAddr;

use crate::{
    NestedError, compose,
    events::{Gate, Intercepted, Interrupted, Request, Virtualized},
    merge,
    permissions::{self, MsrMap},
    recall::Answers,
    route::{self, Inputs, Route},
    svm_insn::{described, read},
    tree::Paging,
};

/// How many blocks of the guest's this processor keeps a block of its own for.
pub const SLOTS: usize = AUXILIARY_BLOCKS;

/// One processor's blocks for running the guest's guests, and which of them
/// was used longest ago.
#[derive(Debug)]
pub struct Slots {
    slots: [Slot; SLOTS],
    /// Every slot, the one used last first.
    recent: [AuxiliarySlot; SLOTS],
}

/// One block this processor runs a guest's guest with, and the block of the
/// guest's it was last built from.
#[derive(Clone, Copy, Debug)]
pub struct Slot {
    /// How the guest's guest's exits are routed, read at every exit it takes.
    route: Route,
    block: BlockId,
    vmcb12: Option<Vmcb12>,
    /// The groups of registers the block holds as the guest's block had them
    /// at the last entry — or as the processor left them at the exit since,
    /// which is what the guest's block was given — and so may keep wherever
    /// the guest says they are unchanged.
    registers: CleanBits,
    /// The register permission map the block runs with.
    msrpm: PhysAddr,
    /// Where the guest's port permission map is copied, where it cannot be
    /// handed to the processor as it is.
    iopm: PhysAddr,
    /// The extension's enable bit as the guest's guest sees it in its extended
    /// feature register. The processor runs it with the bit set whatever it
    /// writes, because it refuses a block without it.
    svme: bool,
    /// The event the guest injected into its guest at its `VMRUN`, which its
    /// block goes on holding until the guest's `VMRUN` ends.
    injected: Option<Event>,
    /// The guest's guest's event whose delivery an exit this hypervisor
    /// answered interrupted, which goes back in at its next entry.
    interrupted: Option<Interrupted>,
    /// The global interrupt flag of a guest's guest that sets and clears its
    /// own with instructions the guest leaves to this hypervisor, and what
    /// clearing it held back.
    gif: Gif,
    /// The interrupt the guest requested for its guest, while it is held out
    /// of the block: because that flag is clear, and the processor would
    /// deliver it whatever the flag says, or because this hypervisor's window
    /// has the block's virtual interrupt.
    request: Option<Request>,
    /// Whether the block's virtual interrupt is this hypervisor's window,
    /// armed to be told when the guest's guest can be interrupted.
    window: bool,
    /// When an interrupt of the guest's own counts while its guest runs.
    gate: Gate,
    /// Which of the guest's own events end its guest's run rather than going
    /// into its guest.
    intercepted: Intercepted,
    /// Where the guest's guest stands with a non-maskable interrupt this
    /// hypervisor delivered into it.
    nmi: NmiBlocking,
    /// What the processor keeps for the guest's guest out of its block.
    virtualized: Virtualized,
    /// Where the guest's register permission map was at the entry, which an
    /// access its guest made is judged against.
    msrpm12: PhysAddr,
    /// The original guest port map, retained for deciding IOIO ownership.
    iopm12: PhysAddr,
    /// The tree of composed nested tables the guest's guest runs on, where
    /// the guest runs it with nested paging of its own.
    paging: Option<Paging>,
    /// The identifier the guest last entered its guest with in this slot
    /// with nested paging of its own: a guest moving its guest to another
    /// one is flushing that guest's translations.
    asid12: Option<u32>,
    /// The permission maps the slot last built, while they can be kept.
    built: Option<Built>,
    /// The pages of the guest's register permission map the slot holds for
    /// what they say.
    held: [Option<PhysAddr>; MSRPM_PAGES],
    /// The guest's answers to its guest's `CPUID`.
    answers: Answers,
}

/// The permission maps a slot built, and what decides whether building them
/// again would give the same.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Built {
    /// The guest's register permission map they were composed out of, or
    /// `None` where the guest intercepted no register.
    msr12: Option<PhysAddr>,
    /// The guest's port permission map, or `None` where the guest intercepted
    /// no port.
    io12: Option<PhysAddr>,
    /// The partition's port permissions at the time the maps were built.
    io_generation: u64,
    /// The maps.
    maps: Maps,
    /// [`Partition::tightened`] before the guest's maps were looked up.
    tightened: u64,
    /// [`Composing::rewritten`] before the guest's register map was read.
    ///
    /// [`Composing::rewritten`]: partition::Composing::rewritten
    rewritten: u64,
}

/// The global interrupt flag of a guest's guest kept by this hypervisor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Gif {
    /// Set.
    Set,
    /// Clear, holding back the non-maskable interrupt the guest posted for its
    /// guest where `nmi` says so — the processor would deliver it whatever the
    /// flag says.
    Clear {
        /// Whether one is held back.
        nmi: bool,
    },
}

/// Where a guest's guest stands with a non-maskable interrupt this hypervisor
/// delivered into it, which blocks any other until its handler returns.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NmiBlocking {
    /// Not inside such a handler.
    Open,
    /// Inside one, its return not yet seen.
    Blocked,
    /// Inside one, its return intercepted at this instruction pointer and let
    /// through, until an exit elsewhere proves it executed.
    Returning(u64),
}

/// The permission maps a guest's guest runs with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Maps {
    /// The register permission map.
    pub msr: PhysAddr,
    /// The port permission map, or zero where the guest intercepts no port
    /// and the processor consults none.
    pub io: u64,
    /// Whether the partition requires port interception even if the guest
    /// cleared its own IOIO intercept.
    pub l0_io: bool,
}

/// A control block of the guest's, where it was found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Vmcb12 {
    /// The address the guest named it by.
    gpa: PhysAddr,
    /// Where the page really is.
    host: PhysAddr,
    /// How many times the description of the guest's memory had been made
    /// stricter when it was found.
    epoch: u64,
}

impl Slots {
    /// A slot for each block `vcpu` may enter besides its own, each holding
    /// nothing, with the pages its permission maps need out of `frames`.
    ///
    /// # Errors
    ///
    /// [`NestedError::Vcpu`] if `vcpu` cannot be given that many blocks, or
    /// [`NestedError::Paging`] if the chunk cannot spare the pages.
    pub fn create(
        vcpu: &mut Vcpu,
        frames: &mut Frames,
        window: DirectMap,
    ) -> Result<Self, NestedError> {
        let mut slots = [Slot {
            route: route::compose(InterceptBitmap::EMPTY, Inputs::empty()).route,
            block: BlockId::Primary,
            vmcb12: None,
            registers: CleanBits::empty(),
            msrpm: PhysAddr::zero(),
            iopm: PhysAddr::zero(),
            svme: false,
            injected: None,
            interrupted: None,
            gif: Gif::Set,
            request: None,
            window: false,
            gate: Gate::Closed,
            intercepted: Intercepted::empty(),
            nmi: NmiBlocking::Open,
            virtualized: Virtualized::empty(),
            msrpm12: PhysAddr::zero(),
            iopm12: PhysAddr::zero(),
            paging: None,
            asid12: None,
            built: None,
            held: [None; MSRPM_PAGES],
            answers: Answers::EMPTY,
        }; SLOTS];
        for slot in &mut slots {
            slot.block = vcpu.create_auxiliary(frames, window)?;
            slot.msrpm = frames.allocate(MSRPM_ORDER)?.start_address();
            slot.iopm = frames.allocate(IOPM_ORDER)?.start_address();
        }
        Ok(Self {
            slots,
            recent: AuxiliarySlot::ALL,
        })
    }

    /// The slot that holds the guest's block at `gpa`, if one does.
    #[must_use]
    pub fn holding(&self, gpa: PhysAddr) -> Option<AuxiliarySlot> {
        self.recent
            .into_iter()
            .find(|&slot| self.slot(slot).vmcb12.is_some_and(|held| held.gpa == gpa))
    }

    /// The slot to run the guest's block at `gpa` with, which becomes the one
    /// used last: the slot already holding it, or the one used longest ago,
    /// emptied.
    ///
    /// An emptied slot's block caches nothing from here on: whatever the
    /// processor holds of it was built from another block of the guest's. It
    /// lets go of the tree of composed tables it held, which was composed for
    /// that block's guest.
    pub fn take(&mut self, vcpu: &mut Vcpu, partition: &Partition, gpa: PhysAddr) -> AuxiliarySlot {
        let held = self
            .recent
            .iter()
            .position(|&slot| self.slot(slot).vmcb12.is_some_and(|held| held.gpa == gpa));
        let slot = promote(&mut self.recent, held.unwrap_or(SLOTS - 1));
        if held.is_none() {
            self.slots[slot as usize].empty(vcpu, partition);
        }
        slot
    }

    /// One slot.
    #[must_use]
    pub const fn slot(&self, slot: AuxiliarySlot) -> &Slot {
        &self.slots[slot as usize]
    }

    /// Every slot.
    #[must_use]
    pub const fn all(&self) -> &[Slot; SLOTS] {
        &self.slots
    }

    /// The same, to change.
    pub const fn slot_mut(&mut self, slot: AuxiliarySlot) -> &mut Slot {
        &mut self.slots[slot as usize]
    }

    /// Makes every slot forget the block of the guest's it was built from,
    /// and let go of the tree of composed tables it held and of the pages of
    /// the guest's it held for what they say.
    ///
    /// What a guest that can no longer have any guest running is owed: none of
    /// its blocks is to be believed any more, and its memory is about to be
    /// put to whatever it starts over with.
    pub fn forget(&mut self, vcpu: &mut Vcpu, partition: &Partition) {
        for slot in &mut self.slots {
            slot.empty(vcpu, partition);
            slot.built = None;
            slot.watch(partition, None);
        }
    }
}

impl Slot {
    /// Forgets the block of the guest's the slot was built from and the
    /// guest's answers to its guest, and lets go of the tree it held.
    ///
    /// A non-maskable interrupt's blocking goes with the block: it was the
    /// guest's guest's that ran in it, and outlives that guest's runs only for
    /// as long as the guest goes on entering the same guest.
    fn empty(&mut self, vcpu: &mut Vcpu, partition: &Partition) {
        self.vmcb12 = None;
        self.registers = CleanBits::empty();
        self.asid12 = None;
        self.answers.forget();
        self.unblock_nmi();
        if let (Some(paging), Some(composing)) = (self.paging.take(), partition.composing()) {
            composing.release(paging.root);
        }
        vcpu.soil_block(self.block, CleanBits::ALL_CACHED);
    }

    /// The tree of composed nested tables the guest's guest runs on, where
    /// the guest runs it with nested paging of its own.
    #[must_use]
    pub const fn paging(&self) -> Option<Paging> {
        self.paging
    }

    /// Records the tree the guest's guest runs on from here on, or that it
    /// runs on none; the tree is the caller's to have held, or let go of.
    pub const fn set_paging(&mut self, paging: Option<Paging>) {
        self.paging = paging;
        if paging.is_none() {
            self.asid12 = None;
        }
    }

    /// The identifier the guest last entered its guest with in this slot with
    /// nested paging of its own, if it has.
    #[must_use]
    pub const fn asid12(&self) -> Option<u32> {
        self.asid12
    }

    /// Records the identifier the guest enters its guest with.
    pub const fn set_asid12(&mut self, asid: u32) {
        self.asid12 = Some(asid);
    }

    /// The guest's answers to its guest's `CPUID`.
    #[must_use]
    pub const fn answers(&self) -> &Answers {
        &self.answers
    }

    /// The same, to change.
    pub const fn answers_mut(&mut self) -> &mut Answers {
        &mut self.answers
    }

    /// The block this processor runs the guest's guest with.
    #[must_use]
    pub const fn block(&self) -> BlockId {
        self.block
    }

    /// How the guest's guest's exits are routed.
    #[must_use]
    pub const fn route(&self) -> &Route {
        &self.route
    }

    /// Routes the guest's guest's exits by `route` from here on, as its block
    /// was built.
    pub const fn set_route(&mut self, route: Route) {
        self.route = route;
    }

    /// The block of the guest's this slot was last built from.
    #[must_use]
    pub const fn vmcb12(&self) -> Option<Vmcb12> {
        self.vmcb12
    }

    /// Records that the slot is built from `vmcb12`.
    pub const fn hold(&mut self, vmcb12: Vmcb12) {
        self.vmcb12 = Some(vmcb12);
    }

    /// The groups of registers to read out of the guest's block afresh, for a
    /// block whose clean field is `clean`: every group but those the guest
    /// says are unchanged and the slot's block holds as the guest's had them.
    ///
    /// A guest's guest that cleared its extended feature register's enable
    /// bit has it clear in the guest's block, which the processor refuses to
    /// enter, and set in the slot's, which the processor insists on — so its
    /// control registers are read afresh whatever the guest says.
    #[must_use]
    pub fn stale(&self, clean: CleanBits) -> CleanBits {
        let mut kept = clean.intersection(self.registers);
        if !self.svme {
            kept.remove(CleanBits::CONTROL_REGISTERS);
        }
        merge::REGISTERS.difference(kept)
    }

    /// Records which groups of registers the block holds as the guest's block
    /// had them.
    pub const fn set_registers(&mut self, groups: CleanBits) {
        self.registers = groups;
    }

    /// Starts a run of the guest's guest whose block injects `injected`, the
    /// guest's own interrupts counting while it runs as `gate` says, those of
    /// the guest's own events `intercepted` names ending its run, and the
    /// processor keeping what `virtualized` names for it.
    ///
    /// The block the guest wrote has the extension's enable bit set, because
    /// the processor refuses one without it — so that is what its guest sees
    /// at first.
    pub fn begin(
        &mut self,
        injected: Event,
        gate: Gate,
        intercepted: Intercepted,
        virtualized: Virtualized,
    ) {
        self.svme = true;
        self.injected = injected.valid().then_some(injected);
        self.interrupted = None;
        self.gif = Gif::Set;
        self.request = None;
        self.window = false;
        self.gate = gate;
        self.intercepted = intercepted;
        self.virtualized = virtualized;
    }

    /// Ends the run, which has taken the injected event out of the guest's
    /// hands either way, and reported or delivered whatever else was owed.
    pub const fn left(&mut self) {
        self.injected = None;
        self.interrupted = None;
        self.request = None;
        self.window = false;
    }

    /// Records the guest's guest's event whose delivery was interrupted.
    pub const fn interrupt(&mut self, interrupted: Interrupted) {
        self.interrupted = Some(interrupted);
    }

    /// Takes the guest's guest's interrupted event, if it has one.
    pub const fn take_interrupted(&mut self) -> Option<Interrupted> {
        self.interrupted.take()
    }

    /// Whether the guest's guest has an interrupted event to be put back.
    #[must_use]
    pub const fn has_interrupted(&self) -> bool {
        self.interrupted.is_some()
    }

    /// The guest's guest's global interrupt flag, where it keeps one through
    /// this hypervisor.
    #[must_use]
    pub const fn gif(&self) -> bool {
        matches!(self.gif, Gif::Set)
    }

    /// Sets that flag, answering whether clearing it held back a
    /// non-maskable interrupt the guest posted for its guest.
    pub const fn set_gif(&mut self) -> bool {
        let held = matches!(self.gif, Gif::Clear { nmi: true });
        self.gif = Gif::Set;
        held
    }

    /// Clears that flag, holding back the non-maskable interrupt the guest
    /// posted for its guest where `nmi` says one is posted.
    pub const fn clear_gif(&mut self, nmi: bool) {
        self.gif = Gif::Clear { nmi };
    }

    /// Whether clearing that flag holds back a non-maskable interrupt the
    /// guest posted for its guest.
    #[must_use]
    pub const fn parked_nmi(&self) -> bool {
        matches!(self.gif, Gif::Clear { nmi: true })
    }

    /// Whether the guest's request for an interrupt in its guest is held back
    /// because its guest's global interrupt flag is clear.
    #[must_use]
    pub const fn parked(&self) -> bool {
        self.request.is_some() && !self.gif()
    }

    /// The guest's request for an interrupt in its guest, while it is held
    /// out of the block.
    #[must_use]
    pub const fn request(&self) -> Option<Request> {
        self.request
    }

    /// Records the request as held out of the block, or as back in it.
    pub const fn set_request(&mut self, request: Option<Request>) {
        self.request = request;
    }

    /// Whether this hypervisor's window has the block's virtual interrupt.
    #[must_use]
    pub const fn window(&self) -> bool {
        self.window
    }

    /// Records the window as armed, or as withdrawn.
    pub const fn set_window(&mut self, window: bool) {
        self.window = window;
    }

    /// When an interrupt of the guest's own counts while its guest runs.
    #[must_use]
    pub const fn gate(&self) -> Gate {
        self.gate
    }

    /// Which of the guest's own events end its guest's run rather than going
    /// into its guest.
    #[must_use]
    pub const fn intercepted(&self) -> Intercepted {
        self.intercepted
    }

    /// What the processor keeps for the guest's guest out of its block.
    #[must_use]
    pub const fn virtualized(&self) -> Virtualized {
        self.virtualized
    }

    /// Whether the guest's guest is inside the handler of a non-maskable
    /// interrupt this hypervisor delivered into it.
    #[must_use]
    pub const fn nmi_blocked(&self) -> bool {
        !matches!(self.nmi, NmiBlocking::Open)
    }

    /// Records that this hypervisor delivered one, whose handler's return is
    /// to be watched for afresh.
    pub const fn block_nmi(&mut self) {
        self.nmi = NmiBlocking::Blocked;
    }

    /// Records that the handler's return executed, or that the guest's guest
    /// whose handler it was is gone.
    pub const fn unblock_nmi(&mut self) {
        self.nmi = NmiBlocking::Open;
    }

    /// Where the guest's guest was when its return from the handler was
    /// intercepted, if it has been and has not been proved executed.
    #[must_use]
    pub const fn iret_awaiting(&self) -> Option<u64> {
        match self.nmi {
            NmiBlocking::Returning(rip) => Some(rip),
            NmiBlocking::Open | NmiBlocking::Blocked => None,
        }
    }

    /// Records that the return at `rip` was intercepted and let through.
    pub const fn await_iret(&mut self, rip: u64) {
        self.nmi = NmiBlocking::Returning(rip);
    }

    /// Where the guest's register permission map was at the entry.
    #[must_use]
    pub const fn msrpm12(&self) -> PhysAddr {
        self.msrpm12
    }

    /// The extension's enable bit as the guest's guest sees it.
    #[must_use]
    pub const fn svme(&self) -> bool {
        self.svme
    }

    /// Records the guest's guest's write of the enable bit.
    pub const fn set_svme(&mut self, svme: bool) {
        self.svme = svme;
    }

    /// The event the guest injected at its `VMRUN`, if it injected one.
    #[must_use]
    pub const fn injected(&self) -> Option<Event> {
        self.injected
    }

    /// The permission maps a guest's guest with `control` runs with in this
    /// slot: the register map out of the guest's and `l0`, the registers this
    /// hypervisor intercepts for the guest; the port map the guest's own, or a
    /// copy of what it would read there.
    ///
    /// Those the slot last built where nothing they were built from has
    /// changed, and built afresh otherwise.
    ///
    /// # Errors
    ///
    /// [`NestedError`] if the guest's memory or the slot's pages could not be
    /// reached.
    pub fn maps(
        &mut self,
        window: DirectMap,
        partition: &Partition,
        control: &ControlArea,
        l0: &MsrMap,
    ) -> Result<Maps, NestedError> {
        self.msrpm12 = page(control.msr_permissions);
        self.iopm12 = page(control.io_permissions);
        let msr12 = control
            .intercept_1
            .contains(Intercepts1::MSR_PROT)
            .then_some(self.msrpm12);
        let io12 = control
            .intercept_1
            .contains(Intercepts1::IOIO_PROT)
            .then_some(self.iopm12);
        if let Some(built) = self.built
            && built.current(
                msr12,
                io12,
                partition.io_generation(),
                partition.tightened(),
                || rewritten(partition),
            )
        {
            if !built.io_current() {
                self.port_map(window, partition, io12)?;
            }
            return Ok(built.maps);
        }
        self.build(window, partition, msr12, io12, l0)
    }

    /// Builds the permission maps out of the guest's register map at `msr12`
    /// and port map at `io12`, where the guest intercepts any register or
    /// port, and `l0`; and keeps them where they can be.
    ///
    /// The guest's maps are read the way the guest's own access would read
    /// them, so a page that is not ordinary memory of the guest's reads as
    /// zeroes — which nothing reports a change to, so a map read from one is
    /// not kept.
    fn build(
        &mut self,
        window: DirectMap,
        partition: &Partition,
        msr12: Option<PhysAddr>,
        io12: Option<PhysAddr>,
        l0: &MsrMap,
    ) -> Result<Maps, NestedError> {
        self.built = None;
        let watched = self.watch(partition, msr12);
        // Both before anything is read: a change made while it is being read
        // leaves what is kept looking stale rather than current.
        let tightened = partition.tightened();
        let rewritten = rewritten(partition);
        let mut msr = window.ptr::<MsrMap>(self.msrpm)?;
        // SAFETY: the two pages were allocated to this slot when it was made
        // and are never handed to anything else, and nothing else of this
        // hypervisor's reaches them. The processor reads them only while it
        // runs the slot's block, which it is not doing while its processor is
        // here.
        let msr = unsafe { msr.as_mut() };
        match msr12 {
            Some(base) => read_pages(partition, base, msr)?,
            None => msr.fill(0),
        }
        permissions::compose(msr, l0);
        let (io, direct) = self.port_map(window, partition, io12)?;
        let maps = Maps {
            msr: self.msrpm,
            io,
            l0_io: partition.io_intercepted(),
        };
        if let Some(rewritten) = rewritten
            && (direct || partition.io_intercepted())
            && (msr12.is_none() || watched)
        {
            self.built = Some(Built {
                msr12,
                io12,
                io_generation: partition.io_generation(),
                maps,
                tightened,
                rewritten,
            });
        }
        Ok(maps)
    }

    /// Builds an owned union for protected ports or a source that cannot be
    /// handed to hardware. A mutable owned map is refreshed on every entry.
    ///
    /// A source-page watch alone cannot make this copy reusable: it does not
    /// revoke writable leaves already installed in composed NPT, and direct
    /// guest VMCB write-back stores do not report source-page writes.
    fn port_map(
        &self,
        window: DirectMap,
        partition: &Partition,
        io12: Option<PhysAddr>,
    ) -> Result<(u64, bool), NestedError> {
        if !partition.io_intercepted() {
            match io12 {
                None => return Ok((0, true)),
                Some(base) => {
                    if let Some(host) = ordinary_run(partition, base)? {
                        return Ok((host.as_u64(), true));
                    }
                }
            }
        }
        let mut copy = window.ptr::<IoMap>(self.iopm)?;
        // SAFETY: these four frames belong only to this slot. Its processor
        // is outside the guest while rebuilding the map and no other slot
        // or processor writes or executes with this allocation.
        let copy = unsafe { copy.as_mut() };
        match io12 {
            Some(base) => read_pages(partition, base, copy.bytes_mut())?,
            None => copy.bytes_mut().fill(0),
        }
        partition.with_io_permissions(|required| copy.union(required));
        Ok((self.iopm.as_u64(), false))
    }

    /// The guest's original port map, for IOIO ownership before any native
    /// controller operation is performed.
    #[must_use]
    pub const fn iopm12(&self) -> PhysAddr {
        self.iopm12
    }

    /// Holds the pages of the guest's register permission map at `msr12` for
    /// what they say, and lets go of those the slot held before; answers
    /// whether every write to them is reported from here on.
    ///
    /// The new pages are held before the old are let go of, so that a page
    /// both name is never given back in between — which would make watching
    /// it again cost a barrier. Watching a page that has only just begun is in
    /// force on the processors that entered the guest since, so the barrier
    /// that makes it so everywhere is passed here, once for every page
    /// pending.
    fn watch(&mut self, partition: &Partition, msr12: Option<PhysAddr>) -> bool {
        let Some(composing) = partition.composing() else {
            return false;
        };
        let mut held = [None; MSRPM_PAGES];
        let mut everywhere = msr12.is_some();
        let mut pending = false;
        if let Some(base) = msr12 {
            for (held, offset) in held.iter_mut().zip((0..).step_by(PAGE_BYTES)) {
                let page = base + offset;
                match composing.hold(page) {
                    Some(Held::Everywhere) => *held = Some(page),
                    Some(Held::Pending) => {
                        *held = Some(page);
                        pending = true;
                    }
                    None => everywhere = false,
                }
            }
        }
        for page in core::mem::replace(&mut self.held, held)
            .into_iter()
            .flatten()
        {
            composing.unhold(page);
        }
        if everywhere && pending {
            everywhere = composing.settle_pending(compose::keeps).is_ok();
        }
        everywhere
    }
}

impl Built {
    /// Whether the existing cache key still describes this entry's maps.
    ///
    /// A mutable owned port map is refreshed separately even on a key hit.
    fn current(
        self,
        msr12: Option<PhysAddr>,
        io12: Option<PhysAddr>,
        io_generation: u64,
        tightened: u64,
        rewritten: impl FnOnce() -> Option<u64>,
    ) -> bool {
        self.msr12 == msr12
            && self.io12 == io12
            && self.io_generation == io_generation
            && self.tightened == tightened
            && (msr12.is_none() || rewritten() == Some(self.rewritten))
    }

    /// Whether a key hit can reuse the port map without reading a source.
    ///
    /// An unprotected cached map is direct, so hardware sees source writes.
    /// A protected map is reusable only without a mutable guest source.
    const fn io_current(self) -> bool {
        !self.maps.l0_io || self.io12.is_none()
    }
}

impl Vmcb12 {
    /// Where the guest's control block at `gpa` is, or `None` where `gpa` is
    /// not ordinary memory of the guest's: this hypervisor's own, which the
    /// guest sees as zeroes, a region a device is answered for, or nothing at
    /// all.
    ///
    /// # Errors
    ///
    /// [`NestedError`] if the guest's memory could not be described or walked.
    pub fn find(partition: &Partition, gpa: PhysAddr) -> Result<Option<Self>, NestedError> {
        // Before the lookup, so that a change made while it runs leaves this
        // looking stale rather than current.
        let epoch = partition.epoch();
        Ok(ordinary(partition, gpa)?.map(|host| Self { gpa, host, epoch }))
    }

    /// The address the guest named the block by.
    #[must_use]
    pub const fn gpa(&self) -> PhysAddr {
        self.gpa
    }

    /// Whether where the block was found can still be believed: nothing has
    /// been made stricter in the guest's memory since.
    #[must_use]
    pub fn current(&self, partition: &Partition) -> bool {
        self.epoch == partition.epoch()
    }

    /// The block, to be read a field at a time through `window`.
    ///
    /// # Errors
    ///
    /// [`NestedError::Paging`] if `window` does not reach it.
    pub fn view(&self, window: DirectMap) -> Result<VmcbView<'static>, NestedError> {
        let block = window.ptr::<Vmcb>(self.host)?;
        // SAFETY: `find` proved the page ordinary memory of the guest's, which
        // the window reaches for as long as this hypervisor runs, and `ptr`
        // proved it aligned for a block and wholly inside the window. The
        // guest may write it meanwhile, which is what the view is for.
        Ok(unsafe { VmcbView::new(block) })
    }

    /// The block, to be written a field at a time through `window`.
    ///
    /// # Errors
    ///
    /// [`NestedError::Paging`] if `window` does not reach it.
    pub fn place(&self, window: DirectMap) -> Result<VmcbPlace<'static>, NestedError> {
        let block = window.ptr::<Vmcb>(self.host)?;
        // SAFETY: as in `view`, and `find` proved the page one the guest may
        // write — which it owns, and this hypervisor writes on its behalf only
        // what a processor would write there.
        Ok(unsafe { VmcbPlace::new(block) })
    }

    /// Copies the block's bytes from `offset` on, through `window`.
    ///
    /// # Errors
    ///
    /// [`NestedError::Paging`] if `window` does not reach them.
    pub fn read(
        &self,
        window: DirectMap,
        offset: usize,
        into: &mut [u8],
    ) -> Result<(), NestedError> {
        // SAFETY: `find` proved the page ordinary memory of the guest's, which
        // the guest owns and no reference of this hypervisor's reaches, and the
        // range stays inside the page. A page the guest is given as memory is
        // never given to anything else, so it is still the guest's even where a
        // later change to the description stopped showing it to the guest.
        unsafe { window.read(self.at(offset, into.len())?, into) }?;
        Ok(())
    }

    /// Where `bytes` bytes from `offset` into the block are, or why they are
    /// not inside it.
    fn at(&self, offset: usize, bytes: usize) -> Result<PhysAddr, NestedError> {
        if offset
            .checked_add(bytes)
            .is_none_or(|end| end > size_of::<Vmcb>())
        {
            return Err(NestedError::OutsideBlock { offset, bytes });
        }
        // Inside the block's own page of physical memory, which no width cuts
        // through: the address arithmetic can neither overflow nor leave the
        // width, and is left without the panic it would otherwise carry.
        Ok(PhysAddr::new_truncate(self.host.as_u64() + offset as u64))
    }
}

/// Where the page at `gpa` really is, if it is ordinary memory of the guest's,
/// which it may read and write and nothing answers for in its place.
fn ordinary(partition: &Partition, gpa: PhysAddr) -> Result<Option<PhysAddr>, NestedError> {
    described(partition, gpa, true)?;
    if partition.region(gpa).is_some() {
        return Ok(None);
    }
    let there = partition.with_physical(|memory| {
        memory
            .writable(gpa, PAGE_BYTES)
            .and_then(|writable| writable.then(|| memory.translate(gpa)).transpose())
    });
    match there {
        Ok(there) => Ok(there.map(|there| there.spa)),
        Err(MemoryError::NonRam { .. } | MemoryError::Undescribed { .. }) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

/// Where a port permission map at `gpa` really is, if every page of it is
/// ordinary memory of the guest's and the pages lie in one run, as the
/// processor reads them.
fn ordinary_run(partition: &Partition, gpa: PhysAddr) -> Result<Option<PhysAddr>, NestedError> {
    let Some(first) = ordinary(partition, gpa)? else {
        return Ok(None);
    };
    for page in 1..IOPM_PAGES {
        let offset = page * PAGE_BYTES as u64;
        if ordinary(partition, gpa + offset)? != Some(first + offset) {
            return Ok(None);
        }
    }
    Ok(Some(first))
}

/// Reads `into.len()` bytes of the guest's memory from `gpa` a page at a time,
/// each page the way the guest's own access would read it.
fn read_pages(partition: &Partition, gpa: PhysAddr, into: &mut [u8]) -> Result<(), NestedError> {
    // Only the address of a page that is read is ever formed: the one past the
    // last can lie beyond the widest physical address, where forming it panics.
    for (piece, offset) in into.chunks_mut(PAGE_BYTES).zip((0..).step_by(PAGE_BYTES)) {
        read(partition, gpa + offset, piece)?;
    }
    Ok(())
}

/// The page a permission map's base address names: the processor ignores its
/// low twelve bits.
fn page(base: u64) -> PhysAddr {
    PhysAddr::new_truncate(base).align_down(MAP_ALIGN as u64)
}

/// How many writes have been reported to the guest's pages held for what they
/// say, or `None` for a guest with nothing to hold them, whose maps are never
/// kept.
fn rewritten(partition: &Partition) -> Option<u64> {
    partition.composing().map(|composing| composing.rewritten())
}

/// The order of the run of pages a register permission map takes.
const MSRPM_ORDER: usize = 1;

/// The pages a register permission map takes.
const MSRPM_PAGES: usize = 1 << MSRPM_ORDER;

/// The order of the smallest run of pages a port permission map fits in.
const IOPM_ORDER: usize = 2;

/// The pages a port permission map takes.
const IOPM_PAGES: u64 = (IOPM_BYTES / PAGE_BYTES) as u64;

/// Moves the slot `at` places into `recent` to the front, and answers which
/// slot that is.
fn promote(recent: &mut [AuxiliarySlot; SLOTS], at: usize) -> AuxiliarySlot {
    let slot = recent[at];
    recent.copy_within(..at, 1);
    recent[0] = slot;
    slot
}

#[cfg(test)]
mod tests {
    //! Slot reuse and permission-map cache decisions without a processor.

    use svm::{ControlArea, intercept::Intercepts1};
    use vcpu::AuxiliarySlot;
    use x86_64::PhysAddr;

    use super::{Built, Maps, SLOTS, page, promote};

    #[test]
    fn the_slot_used_longest_ago_goes_first() {
        let mut recent = AuxiliarySlot::ALL;
        assert_eq!(promote(&mut recent, SLOTS - 1), AuxiliarySlot::Fourth);
        assert_eq!(
            recent,
            [
                AuxiliarySlot::Fourth,
                AuxiliarySlot::First,
                AuxiliarySlot::Second,
                AuxiliarySlot::Third
            ]
        );
        assert_eq!(promote(&mut recent, 2), AuxiliarySlot::Second);
        assert_eq!(
            recent,
            [
                AuxiliarySlot::Second,
                AuxiliarySlot::Fourth,
                AuxiliarySlot::First,
                AuxiliarySlot::Third
            ]
        );
        assert_eq!(promote(&mut recent, 0), AuxiliarySlot::Second);
        assert_eq!(recent[0], AuxiliarySlot::Second);
    }

    fn built(msr12: Option<PhysAddr>, io12: Option<PhysAddr>, l0_io: bool) -> Built {
        Built {
            msr12,
            io12,
            io_generation: u64::from(l0_io),
            maps: Maps {
                msr: PhysAddr::new(0x1000),
                io: 0x2000,
                l0_io,
            },
            tightened: 3,
            rewritten: 5,
        }
    }

    #[test]
    fn every_source_base_and_intercept_enable_transition_misses_the_key() {
        let sources = [
            None,
            Some(PhysAddr::new(0x8000)),
            Some(PhysAddr::new(0xc000)),
        ];
        for msr12 in sources {
            for io12 in sources {
                let cached = built(msr12, io12, true);
                for next_msr in sources {
                    for next_io in sources {
                        assert_eq!(
                            cached.current(next_msr, next_io, 1, 3, || Some(5)),
                            msr12 == next_msr && io12 == next_io,
                            "{msr12:?}/{io12:?} -> {next_msr:?}/{next_io:?}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn every_required_port_generation_and_memory_tightening_invalidates() {
        for msr12 in [None, Some(PhysAddr::new(0x8000))] {
            for io12 in [None, Some(PhysAddr::new(0xc000))] {
                let cached = built(msr12, io12, true);
                for generation in [0, 1, 2, u64::MAX] {
                    for tightened in [0, 2, 3, 4, u64::MAX] {
                        assert_eq!(
                            cached.current(msr12, io12, generation, tightened, || Some(5)),
                            generation == 1 && tightened == 3
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn reported_writes_and_watch_loss_invalidate_every_cached_msr_source() {
        for io12 in [None, Some(PhysAddr::new(0xc000))] {
            let msr12 = Some(PhysAddr::new(0x8000));
            let cached = built(msr12, io12, true);
            for rewritten in [None, Some(0), Some(4), Some(5), Some(6), Some(u64::MAX)] {
                assert_eq!(
                    cached.current(msr12, io12, 1, 3, || rewritten),
                    rewritten == Some(5)
                );
            }
        }
    }

    #[test]
    fn only_direct_or_source_free_port_maps_are_reusable_on_a_key_hit() {
        for l0_io in [false, true] {
            for msr12 in [None, Some(PhysAddr::new(0x8000))] {
                for io12 in [None, Some(PhysAddr::new(0xc000))] {
                    let cached = built(msr12, io12, l0_io);
                    assert!(cached.current(msr12, io12, u64::from(l0_io), 3, || Some(5)));
                    assert_eq!(cached.io_current(), !l0_io || io12.is_none());
                }
            }
        }
    }

    #[test]
    fn same_base_and_unchanged_generations_never_authorize_a_mutable_port_copy_hit() {
        let io12 = Some(PhysAddr::new(0xc000));
        let cached = built(None, io12, true);
        for rewritten in [None, Some(0), Some(5), Some(6), Some(u64::MAX)] {
            assert!(cached.current(None, io12, 1, 3, || rewritten));
            assert!(
                !cached.io_current(),
                "mutable contents must be read even when no source write was reported"
            );
        }
    }

    #[test]
    fn map_bases_ignore_only_the_architecturally_ignored_low_bits() {
        let base = PhysAddr::new(0xc000);
        for low in 0..svm::PAGE_BYTES {
            assert_eq!(page(base.as_u64() + low as u64), base);
        }
        assert_ne!(page(base.as_u64() + svm::PAGE_BYTES as u64), base);
        let mut control = ControlArea::zeroed();
        control.io_permissions = base.as_u64() + 1;
        let source = |control: &ControlArea| {
            control
                .intercept_1
                .contains(Intercepts1::IOIO_PROT)
                .then(|| page(control.io_permissions))
        };
        assert_eq!(source(&control), None);
        control.intercept_1 = Intercepts1::IOIO_PROT;
        assert_eq!(source(&control), Some(base));
    }

    #[test]
    fn unrelated_or_source_free_maps_do_not_load_the_source_write_generation() {
        let msr12 = Some(PhysAddr::new(0x8000));
        let io12 = Some(PhysAddr::new(0xc000));
        let cached = built(msr12, io12, true);
        let needless = || panic!("the source write generation is not needed");
        assert!(!cached.current(None, io12, 1, 3, needless));
        assert!(!cached.current(msr12, None, 1, 3, needless));
        assert!(!cached.current(msr12, io12, 2, 3, needless));
        assert!(!cached.current(msr12, io12, 1, 4, needless));
        assert!(built(None, io12, true).current(None, io12, 1, 3, needless));
    }
}
