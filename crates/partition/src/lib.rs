//! One guest, across every processor it runs on.
//!
//! A virtual processor is one processor's view of a guest; this is the guest.
//! What lives here is what every one of its processors shares and none of them
//! owns: the description of its memory, the tags cached translations are kept
//! apart by — its own, and its guests' where it may run guests of its own —
//! and, when the processor delivers its interrupts without an exit, the tables
//! that tell the hardware where. What does not live here is anything about
//! running — that is [`vcpu`], and the split is deliberate, because entering a
//! guest is a per-processor act and deciding what a guest *is* is not.
//!
//! Pulzar runs one guest. The type is still a partition rather than a global,
//! because the interesting properties are all about which guest a thing belongs
//! to, and a design that answers that with "the only one" has to be taken apart
//! before it can answer anything else.
//!
//! # There is no roster
//!
//! A partition does not keep a list of its virtual processors. Each processor
//! creates its own and owns it, and nothing yet enumerates them — a table
//! nothing reads is a table that can quietly disagree with reality.
//!
//! # The devices belong to the guest, not to a processor
//!
//! Which regions of a guest's memory the hypervisor answers for is a property
//! of the guest: a guest physical address means the same thing on every
//! processor running it. So the set lives here, and every processor reaches the
//! same one.
//!
//! What answers for a region and where the region is are two records, kept
//! apart on purpose. Where it is belongs to the nested tables, which are the
//! only thing a fault can consult; what answers for it belongs to the set here;
//! and the two are tied by the name the tables hand out. So a device is
//! registered at any time, a region is trapped or given at any time, and
//! neither decision has to wait for the other.

#![no_std]

extern crate alloc;

use core::ops::Range;

mod asid;
mod io;
mod temporary;

use avic::GuestMemory;
use cpu::CpuIndex;
use emulate::{EmulateError, Mmio, MmioError, Outcome as Performed, Region};
use log::{error, info};
/// How a guest translates its addresses, which is what
/// [`Partition::with_memory`] needs and what a caller reads out of a virtual
/// processor before borrowing one.
pub use memory::Addressing;
use memory::{
    Access, Composed, Host as Machine, Line, Linear, MemoryError, NestedTables, Physical, Viewed,
};
use npt::{
    Answered, Change, Exposure, Leaf, Npt, NptError, Outcome, RegionTag,
    nested::{
        Chain, ComposedLeaf, Composer, Fill, Held, Installed, RootKey, RootRef, Shadowed, Written,
    },
};
use paging::{AddressSpace, chunk};
use spin::{Once, RwLock};
use svm::{
    exit::NestedPageFault,
    permissions::{IoMap, IoRange},
};
use thiserror::Error;
use vcpu::{AvicProvision, Guest, Host, Vcpu, VcpuError};
use vlapic::VlapicError;
use x86_64::PhysAddr;

use crate::asid::nested_count;
pub use crate::{
    asid::{Asid, AsidBlock, Asids},
    temporary::TrappedPage,
};

/// Whose physical memory a call that reaches into the guest addresses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Space {
    /// The memory of the guest that is running: the guest's own, or where it
    /// is a guest's guest that exited, that guest's through its tables.
    Running,
    /// The guest's own, whichever guest is running.
    Guest,
    /// The machine's, with no tables in between.
    Host,
}

/// A space was asked for that this image does not trust its guest with.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
#[error("this image does not trust its guest with that memory")]
pub struct Untrusted;

/// What nested virtualization support a partition sets aside at bring-up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NestedSupport {
    /// The guest may not run guests of its own.
    Disabled,
    /// The guest may run guests of its own, without composed nested page
    /// tables.
    Base,
    /// The guest may run guests of its own, including composed nested page
    /// tables.
    Composed,
}

impl NestedSupport {
    /// Whether the partition reserves nested address space identifiers.
    const fn enabled(self) -> bool {
        !matches!(self, Self::Disabled)
    }

    /// Whether the partition reserves composed nested page tables.
    const fn composed(self) -> bool {
        matches!(self, Self::Composed)
    }
}

/// One guest: its memory, the tag its translations carry, and the tables its
/// interrupts run on when the hardware delivers them.
#[derive(Debug)]
pub struct Partition {
    npt: Npt,
    nested_cr3: PhysAddr,
    asid: Asid,
    l2_asids: Option<AsidBlock>,
    /// The nested tables composed for the guest's guests the guest runs with
    /// nested paging of its own, where it may run any.
    composer: Option<Composer>,
    avic: Option<vcpu::AvicTables>,
    io: io::Permissions,
    devices: RwLock<Mmio>,
}

/// What running a guest's guest with nested paging of the guest's needs of the
/// guest: the nested tables composed for its guests, together with the
/// guest's own they are composed out of.
#[derive(Clone, Copy, Debug)]
pub struct Composing<'a> {
    npt: &'a Npt,
    composer: &'a Composer,
}

impl Partition {
    /// Builds the one guest this hypervisor runs.
    ///
    /// Its memory is described lazily, so nothing is mapped here: the tables
    /// start empty and the guest's first access to any address is what
    /// describes the region containing it.
    ///
    /// `avic` is the set of structures hardware-driven interrupt delivery runs
    /// on, or `None` while every interrupt still exits and is emulated. It is
    /// shared by every processor of the guest; what is per-processor is
    /// resolved when each one attaches.
    ///
    /// `nested` says whether the guest may run guests of its own, and whether
    /// composed nested page tables are set aside for them. Whenever nested
    /// execution is enabled, the identifiers its guests are tagged with are set
    /// aside here, in one block right behind the guest's own and before
    /// anything else could take one: every identifier the processor has left,
    /// up to a cap. Where [`NestedSupport::Composed`] is requested, the frames
    /// the composed nested page tables are built out of are also carved from
    /// the chunk, once, sized for every processor the machine has.
    ///
    /// # Errors
    ///
    /// [`PartitionError::NoSvm`] on a processor with no virtualization
    /// extension, [`PartitionError::OutOfAsids`] on one that can tag no guest
    /// or not the guest's guests too, or [`PartitionError::Npt`] if the chunk
    /// cannot back the tables.
    pub fn establish(
        space: &mut AddressSpace,
        avic: Option<vcpu::AvicTables>,
        nested: NestedSupport,
    ) -> Result<Self, PartitionError> {
        let asids = asids()?;
        let asid = asids.take()?;
        let l2_asids = nested
            .enabled()
            .then(|| asids.take_block(nested_count(asids.count())))
            .transpose()?;
        let window = space.direct_map();
        let npt = Npt::create(space.frames(), window)?;
        let processors = cpu::roster().map_or(1, cpu::Roster::count);
        let composer = nested
            .composed()
            .then(|| Composer::create(space.frames(), window, processors))
            .transpose()?;
        let io = io::Permissions::create(space.frames(), window)?;
        Ok(Self {
            nested_cr3: npt.root(),
            npt,
            asid,
            l2_asids,
            composer,
            avic,
            io,
            devices: RwLock::new(Mmio::new()),
        })
    }

    /// Intercepts every byte of a port range before processors attach.
    ///
    /// The caller prepares all ranges while it owns the partition exclusively,
    /// then publishes the partition to its processors. Each attached primary
    /// VMCB and every nested entry inherit these same permissions.
    pub fn intercept_ports(&mut self, range: IoRange) {
        self.io.intercept(range);
    }

    /// Whether the partition protects any physical port.
    #[must_use]
    pub const fn io_intercepted(&self) -> bool {
        self.io.intercepted()
    }

    /// The generation of the port permissions prepared for this partition.
    #[must_use]
    pub const fn io_generation(&self) -> u64 {
        self.io.generation()
    }

    /// Borrows the immutable port map shared by its primary processors.
    pub fn with_io_permissions<T>(&self, use_map: impl FnOnce(&IoMap) -> T) -> T {
        use_map(self.io.map())
    }

    /// Takes over the regions the hypervisor answers for instead of the
    /// hardware behind them.
    ///
    /// Two things per region, and they are separate decisions tied by one name.
    /// The nested tables are told to trap the region where the region is
    /// trapped at all, and answer with the name they gave it; and the
    /// device that answers for that name is recorded here. A region whose
    /// `trap` is `None` says nothing to the tables — something else already
    /// describes it, a page given to the guest over a frame nothing reads
    /// being the case that exists — and the name it already holds is the
    /// one its device is registered under.
    ///
    /// May be called at any time, as often as it likes: what a trap makes
    /// stricter is answered with rather than discharged here, so a caller can
    /// coalesce a set of them into one barrier.
    ///
    /// # Errors
    ///
    /// [`PartitionError::Unnamed`] for a device offered for a region nothing
    /// describes as one this hypervisor answers for, [`PartitionError::Npt`] if
    /// a region cannot be trapped, or [`PartitionError::Mmio`] if a device
    /// cannot be registered. A newly trapped region is released if its device
    /// registration fails. Earlier successful registrations remain installed.
    pub fn interpose(
        &self,
        space: &mut AddressSpace,
        regions: impl IntoIterator<Item = Region>,
    ) -> Result<Change, PartitionError> {
        let mut owed = Change::None;
        for region in regions {
            let (gpa, bytes) = (region.gpa, region.bytes);
            let newly_trapped = region.trap.is_some() && self.npt.region(gpa).is_none();
            let tag = match region.trap {
                Some(trap) => {
                    let (tag, change) = self.npt.protect(space.frames(), gpa, bytes, trap)?;
                    owed = owed.and(change);
                    tag
                }
                // Nothing for the tables to change: whatever describes the region
                // already does, and a region they describe already has a name.
                None => {
                    self.npt
                        .region(gpa)
                        .ok_or(PartitionError::Unnamed { gpa: gpa.as_u64() })?
                        .tag
                }
            };
            let registered = self
                .devices
                .write()
                .register(space, tag, gpa, bytes, region.device);
            if let Err(error) = registered {
                if newly_trapped {
                    owed = owed.and(self.npt.release(gpa, bytes)?);
                }
                self.npt.barrier(owed)?;
                return Err(error.into());
            }
        }
        Ok(owed)
    }

    /// Discharges what a change to the guest's memory made stricter, so that no
    /// processor can begin an access with a translation it invalidated.
    ///
    /// Every operation that describes a guest's memory answers with what it
    /// made stricter rather than discharging it, so a caller making several
    /// of them pays for one barrier rather than one each. A
    /// [`Change::None`] or a [`Change::Loosened`] costs nothing at all and
    /// reaches nobody.
    ///
    /// # Errors
    ///
    /// [`PartitionError::Npt`] if a processor inside the guest could not be
    /// made to leave it, which means it may still be acting on what the
    /// change replaced.
    pub fn barrier(&self, change: Change) -> Result<(), PartitionError> {
        Ok(self.npt.barrier(change)?)
    }

    /// Marks one 4 KiB guest physical page non-executable (`NX = 1`) while
    /// keeping reads and writes native, for execute-trap function detours.
    ///
    /// Returns the assigned region tag and the [`Change`] the caller must hand
    /// to [`Partition::barrier`] after dropping the address space lock.
    ///
    /// # Errors
    ///
    /// [`PartitionError::Npt`] if `page` is unaligned, already claimed by
    /// another region, or cannot be split into 4 KiB entries.
    pub fn protect_execute(
        &self,
        space: &mut AddressSpace,
        page: PhysAddr,
    ) -> Result<(RegionTag, Change), PartitionError> {
        Ok(self
            .npt
            .protect(space.frames(), page, chunk::FRAME_SIZE, npt::Trap::Execute)?)
    }

    /// Releases an execute-trap 4 KiB page installed with
    /// [`Partition::protect_execute`], restoring normal executable RAM.
    ///
    /// # Errors
    ///
    /// [`PartitionError::Npt`] if `page` is not a live protected page or the
    /// tables cannot be updated.
    pub fn release_execute(&self, page: PhysAddr) -> Result<Change, PartitionError> {
        Ok(self.npt.release(page, chunk::FRAME_SIZE)?)
    }

    /// Temporarily allows or re-denies execution on a 4 KiB page protected
    /// with [`Partition::protect_execute`] (for single-stepping non-hooked
    /// instructions on the same page).
    ///
    /// # Errors
    ///
    /// [`PartitionError::Npt`] if `page` is unaligned or the tables cannot be
    /// walked.
    pub fn set_execute(&self, page: PhysAddr, executable: bool) -> Result<Change, PartitionError> {
        Ok(self.npt.set_execute(page, executable)?)
    }

    /// Stops trapping a region that [`Partition::interpose`] recorded, giving
    /// the hardware's own answer for it back to the guest: the region is
    /// forgotten, so its next access faults once more and is refilled with its
    /// underlying description — for a device BAR, pass-through to the hardware.
    ///
    /// For a trap whose one-time purpose is served — a value spoofed into a
    /// register the guest has since cached in RAM — this ends the per-access
    /// exits the trap costs, which on a hot MMIO page (a GPU doorbell rung
    /// under load) is the difference between native and badly throttled. Any
    /// device still registered for the region is simply never consulted again.
    ///
    /// # Errors
    ///
    /// [`PartitionError::Npt`] if no region was recorded at exactly this range,
    /// the range is not a whole number of pages on a page boundary, or a
    /// processor could not be made to leave the guest to discharge the change.
    pub fn reveal(&self, gpa: PhysAddr, bytes: u64) -> Result<(), PartitionError> {
        let change = self.npt.release(gpa, bytes)?;
        self.barrier(change)
    }

    /// The region something other than the hardware answers for that a guest
    /// physical address is in, or `None` if the hardware answers for it.
    ///
    /// What an exit path asks when it has an address and needs the name the
    /// device answering it is kept under — which is every exit that reports an
    /// access the hardware performed part of rather than faulting on.
    #[must_use]
    pub fn region(&self, gpa: PhysAddr) -> Option<Answered> {
        self.npt.region(gpa)
    }

    /// Performs the instruction behind an access to a region this hypervisor
    /// answers for.
    ///
    /// `tag` is the region the access is in, which the caller has from the
    /// fault or from [`Partition::region`]. Nothing is decoded until
    /// something is known to answer for it: a region that is described as
    /// this hypervisor's with no device registered is a state the two
    /// decisions being independent allows, and decoding an instruction to
    /// dispatch into nothing would report the wrong thing about it.
    ///
    /// The instruction is the running guest's, and `gpa` an address of what
    /// it calls physical: the guest's own, or where `nested` names the
    /// guest's tables for a guest of its own that is running, that guest's —
    /// whose instruction is decoded and performed through those tables, and
    /// whose access reaches the device where the guest's tables send it.
    ///
    /// # Errors
    ///
    /// [`EmulateError::NoDevice`] if nothing answers for that region, or
    /// whatever performing the instruction reports.
    pub fn dispatch(
        &self,
        vcpu: &mut Vcpu,
        tag: RegionTag,
        gpa: PhysAddr,
        cause: NestedPageFault,
        nested: Option<NestedTables>,
    ) -> Result<Performed, EmulateError> {
        let devices = self.devices.read();
        if !devices.answers(tag) {
            return Err(EmulateError::NoDevice {
                region: tag.number(),
            });
        }
        let addressing = Addressing::from_vcpu(vcpu);
        let running = self.running(nested);
        devices.dispatch(vcpu, Linear::new(running, addressing), gpa, cause)
    }

    /// Performs a port instruction using this guest's memory and MMIO devices.
    ///
    /// # Errors
    ///
    /// As [`emulate::Mmio::port`].
    pub fn port(
        &self,
        vcpu: &mut Vcpu,
        ports: &mut impl emulate::Ports,
        nested: Option<NestedTables>,
    ) -> Result<Performed, EmulateError> {
        let devices = self.devices.read();
        let addressing = Addressing::from_vcpu(vcpu);
        let physical = Physical::new(&self.npt, self.npt.window())
            .observe_generated_writes(self.composer.as_ref());
        let running = match nested {
            Some(tables) => Viewed::Nested(Composed::new(physical, tables)),
            None => Viewed::Own(physical),
        };
        let access = svm::exit::IoAccess::from_bits(vcpu.control().exit_info_1);
        let next_rip = vcpu.control().exit_info_2;
        devices.port(
            vcpu,
            Linear::new(running, addressing),
            ports,
            access,
            next_rip,
        )
    }

    /// Builds the calling processor's virtual processor for this guest.
    ///
    /// The control block it produces names this guest's memory and carries this
    /// guest's tag, and holds no guest state at all — no instruction pointer,
    /// no stack pointer, no segments. It describes where a guest would run,
    /// not a guest.
    ///
    /// # Errors
    ///
    /// [`PartitionError::Vcpu`] if the chunk cannot spare a control block or
    /// the window cannot reach it, or [`PartitionError::Vlapic`] if the
    /// interrupt structures exist but this processor has no place in them.
    pub fn attach(
        &self,
        host: &'static Host,
        space: &mut AddressSpace,
    ) -> Result<Vcpu, PartitionError> {
        let window = space.direct_map();
        let avic = match self.avic {
            Some(tables) => Some(AvicProvision {
                backing_page: vlapic::register_page()?,
                tables,
            }),
            None => None,
        };
        Ok(Vcpu::create(
            host,
            space.frames(),
            window,
            Guest {
                nested_cr3: self.nested_cr3,
                asid: self.asid.number(),
                avic,
                io_permissions: self.io.provision(),
            },
        )?)
    }

    /// Sends one page of the guest's memory to the zero sink rather than the
    /// hardware behind it, and answers with what that made stricter.
    ///
    /// What the interrupt controllers' register page becomes when the
    /// processor serves the controller itself: a read that no longer exits
    /// must still land somewhere.
    ///
    /// The page it leaves behind is the one exception to the rest of the chunk
    /// being an immutable page of zeroes to the guest, and it is an exception
    /// in both directions: the frame is writable, so the guest may store to
    /// hypervisor-owned memory and read back what it stored. That is what the
    /// acceleration requires — the redirect needs a writable leaf at the
    /// address it redirects away from — and it is harmless because the
    /// frame is allocated for this page alone, never released, and read
    /// back by nothing.
    ///
    /// # Errors
    ///
    /// [`PartitionError::Npt`] if the page cannot be sunk — because it is
    /// already sunk, because it is one the hypervisor has taken over, or
    /// because the chunk cannot spare the frame behind it.
    pub fn sink(&self, space: &mut AddressSpace, gpa: PhysAddr) -> Result<Change, PartitionError> {
        let (_, change) = self.npt.sink(space.frames(), gpa)?;
        Ok(change)
    }

    /// Stops giving that page to the guest, leaving it with no translation and
    /// its frame held back until the barrier this owes has passed.
    ///
    /// The counterpart of [`Partition::sink`], and the direction that pays: a
    /// processor which has run this guest may hold a translation of the page to
    /// the frame being handed back, so the frame is not reusable until the
    /// barrier has returned.
    ///
    /// # Errors
    ///
    /// [`PartitionError::Npt`] if the page was not being sunk, or if the tables
    /// describing it cannot be reached.
    pub fn unsink(&self, gpa: PhysAddr) -> Result<Change, PartitionError> {
        Ok(self.npt.unsink(gpa)?)
    }

    /// Backs one page of the guest's memory with `frame`, a frame of the
    /// hypervisor's that the guest reads and writes as memory at the same
    /// guest physical address and the hypervisor reads and writes too, and
    /// answers with what that made stricter.
    ///
    /// The address the guest reaches the page at does not move; only what is
    /// behind it does. That is what lets a device firmware described at an
    /// address be presented by the hypervisor at that same address. The frame
    /// is the caller's, filled first, and the page is backed for as long as
    /// the guest runs.
    ///
    /// # Errors
    ///
    /// [`PartitionError::Npt`] if the page cannot be backed: it is described
    /// another way already, it is the hypervisor's own memory, or the tables
    /// describing it cannot be built.
    pub fn back(
        &self,
        space: &mut AddressSpace,
        gpa: PhysAddr,
        frame: PhysAddr,
    ) -> Result<Change, PartitionError> {
        Ok(self.npt.back(space.frames(), gpa, frame)?)
    }

    /// Backs a contiguous guest physical range `[gpa, gpa + bytes)` with
    /// contiguous hypervisor frames starting at `frame`.
    ///
    /// # Errors
    ///
    /// [`PartitionError::Npt`] if the range cannot be backed.
    pub fn back_range(
        &self,
        space: &mut AddressSpace,
        gpa: PhysAddr,
        frame: PhysAddr,
        bytes: u64,
    ) -> Result<Change, PartitionError> {
        Ok(self.npt.back_range(space.frames(), gpa, frame, bytes)?)
    }

    /// The owned backing of a carried guest page, including its byte offset.
    ///
    /// Queried from the memory description even before a hardware translation
    /// exists, so boot-time table publication preserves previously carried
    /// bytes.
    #[must_use]
    pub fn backing(&self, gpa: PhysAddr) -> Option<PhysAddr> {
        self.npt.backing(gpa)
    }

    /// Describes the region containing a guest physical address the guest could
    /// not reach.
    ///
    /// What an exit handler calls on a nested page fault: `gpa` is the second
    /// exit-information field and `cause` the first, decoded.
    ///
    /// # Errors
    ///
    /// [`PartitionError::Npt`] if the region cannot be described.
    pub fn resolve(
        &self,
        gpa: PhysAddr,
        cause: NestedPageFault,
    ) -> Result<Outcome, PartitionError> {
        Ok(self.npt.fault(gpa, cause)?)
    }

    /// Stops watching the writes of one page of the guest's memory, after
    /// which they reach the page without an exit.
    ///
    /// Grants permission, so the [`Change`] it answers with owes nothing; it
    /// is answered all the same, for a caller to discharge as it does every
    /// other.
    ///
    /// # Errors
    ///
    /// [`PartitionError::Npt`] if the page is not a page boundary or the
    /// tables describing it cannot be reached.
    pub fn untrack(&self, page: PhysAddr) -> Result<Change, PartitionError> {
        Ok(self.npt.untrack(page)?)
    }

    /// Makes immutable hypervisor-owned entry code or data visible to the
    /// guest, and answers with what that made stricter.
    ///
    /// The allocator the tables it needs come from is the caller's, which is
    /// what the address space is while the guest is being built.
    ///
    /// # Errors
    ///
    /// [`PartitionError::Npt`] if the requested range cannot be exposed.
    pub fn expose(
        &self,
        space: &mut AddressSpace,
        gpa: PhysAddr,
        bytes: u64,
        exposure: Exposure,
    ) -> Result<Change, PartitionError> {
        Ok(self.npt.expose(space.frames(), gpa, bytes, exposure)?)
    }

    /// Takes back what [`Partition::expose`] made visible, leaving the range
    /// reading as zeroes like the rest of the hypervisor's memory.
    ///
    /// How entry code is retired once the guest is past it. It takes permission
    /// away, so a processor that has run this guest may hold a translation
    /// these tables no longer justify; the barrier that answers for it is the
    /// caller's to discharge, and the processor making the next entry discards
    /// what it cached on the way in.
    ///
    /// # Errors
    ///
    /// [`PartitionError::Npt`] if the range cannot be concealed.
    pub fn conceal(&self, gpa: PhysAddr, bytes: u64) -> Result<Change, PartitionError> {
        Ok(self.npt.conceal(gpa, bytes)?)
    }

    /// Publishes that this processor is entering the guest, and arms the
    /// discard of what it cached of the guest's memory where that memory
    /// has changed since its last entry.
    ///
    /// What the tables need on the way in, and the whole of what being able to
    /// change a guest's memory while it runs costs a world switch.
    ///
    /// Which processor it is is read here rather than handed in. The tables
    /// reach a processor by its position in the machine's roster, and the only
    /// processor that can honestly answer that is the one entering — so a
    /// parameter would be a fact the caller has to fetch for this and could
    /// fetch wrongly.
    pub fn before_entry(&self, vcpu: &mut Vcpu) {
        self.npt.before_entry(vcpu, here());
    }

    /// Publishes that this processor has left the guest, so that a change to
    /// the guest's memory stops having to make it leave.
    pub fn after_exit(&self) {
        self.npt.after_exit(here());
    }

    /// How many times the description of this guest's memory has been made
    /// stricter.
    ///
    /// What lets a fact about the guest's memory be remembered rather than
    /// looked up again: one found while this read some value stays true for as
    /// long as it still reads that value.
    #[must_use]
    pub fn epoch(&self) -> u64 {
        self.npt.epoch()
    }

    /// How many times what an address of this guest's means has been made
    /// stricter.
    ///
    /// Narrower than [`Partition::epoch`], which also moves for barriers that
    /// change no meaning — those that free what the tables gave up. What was
    /// found out about an address while this read some value still holds for
    /// as long as it reads that value, against every change that could have
    /// made it false.
    #[must_use]
    pub fn tightened(&self) -> u64 {
        self.npt.tightened()
    }

    /// Borrows this guest's memory translated the way one virtual processor
    /// currently translates.
    ///
    /// Takes how the guest translates rather than the state-save area it was
    /// read out of, because [`Addressing`] is a small copied value and a save
    /// area is not — and because a caller that borrows the save area to make
    /// this call has borrowed the virtual processor, which is usually the very
    /// thing the closure needs.
    ///
    /// What it hands out is a view coherent per entry rather than across the
    /// whole closure, which is exactly what the hardware gives the guest: the
    /// tables answer every translation out of whatever they say at the moment
    /// it is asked, and nothing is held to keep two of them agreeing. So the
    /// closure may reach for the tables again — a device answering an
    /// intercepted access may resolve a fault — because there is nothing here
    /// to deadlock on.
    pub fn with_memory<T>(
        &self,
        addressing: Addressing,
        use_memory: impl for<'a> FnOnce(Linear<'a>) -> T,
    ) -> T {
        let physical = Physical::new(&self.npt, self.npt.window());
        use_memory(Linear::new(physical, addressing))
    }

    /// Borrows the memory of whichever guest is running, translated the way
    /// that guest translates: the guest's own, or where `nested` names the
    /// guest's tables for a guest of its own that is running, that guest's
    /// through them.
    ///
    /// What decoding an instruction of the guest that exited needs, at either
    /// level, with the same per-entry coherence as [`Partition::with_memory`].
    pub fn with_running_memory<T>(
        &self,
        nested: Option<NestedTables>,
        addressing: Addressing,
        use_memory: impl for<'a> FnOnce(Linear<'a, Viewed<'a>>) -> T,
    ) -> T {
        use_memory(Linear::new(self.running(nested), addressing))
    }

    /// Borrows the physical memory a debugging call names, as `nested` says
    /// about the guest that is running.
    ///
    /// # Errors
    ///
    /// [`Untrusted`] for a space that exists only in an image built to trust
    /// its guest, which this is not.
    pub fn memory_in(
        &self,
        space: Space,
        nested: Option<NestedTables>,
    ) -> Result<Viewed<'_>, Untrusted> {
        match space {
            Space::Running => Ok(self.running(nested)),
            Space::Guest if config::TRUSTED_GUEST => {
                Ok(Viewed::Own(Physical::new(&self.npt, self.npt.window())))
            }
            Space::Host => Machine::new(self.npt.window())
                .map(Viewed::Host)
                .ok_or(Untrusted),
            Space::Guest => Err(Untrusted),
        }
    }

    /// The physical memory of whichever guest is running, as `nested` says.
    fn running(&self, nested: Option<NestedTables>) -> Viewed<'_> {
        let physical = Physical::new(&self.npt, self.npt.window());
        match nested {
            Some(tables) => Viewed::Nested(Composed::new(physical, tables)),
            None => Viewed::Own(physical),
        }
    }

    /// Borrows this guest's memory as physical, the way the hardware behind a
    /// device sees it.
    ///
    /// For a holder that works in guest-physical terms and has no guest
    /// translation to offer — a device answering an access, reading the
    /// queues its hardware shares with the guest. The view is the same one
    /// [`Partition::with_memory`] builds its linear view on, with the same
    /// per-entry coherence, and the same absence of anything to deadlock on.
    pub fn with_physical<T>(&self, use_memory: impl for<'a> FnOnce(Physical<'a>) -> T) -> T {
        let physical = Physical::new(&self.npt, self.npt.window());
        use_memory(physical)
    }

    /// The line of the machine's memory a monitor armed on `gpa` watches,
    /// `bytes` wide, `gpa` being what the running guest calls physical — the
    /// guest's own memory, or where `nested` names the guest's tables for a
    /// guest of its own that is running, that guest's through them.
    ///
    /// `None` where it is no line a monitor can watch: something other than
    /// the hardware answers for the address, it is not RAM, or the guest's
    /// tables do not translate it for its guest. Asking the guest's tables
    /// sets nothing in them, as a monitor's check of an address is a check and
    /// not an access.
    ///
    /// # Errors
    ///
    /// As [`Physical::line`], or whatever stops the guest's tables being
    /// walked.
    pub fn line(
        &self,
        nested: Option<NestedTables>,
        gpa: PhysAddr,
        bytes: u64,
    ) -> Result<Option<Line>, MemoryError> {
        let physical = Physical::new(&self.npt, self.npt.window());
        let gpa = match nested {
            Some(tables) => {
                match Composed::new(physical, tables).translate(gpa, Access::Read, false) {
                    Ok((there, _)) => there,
                    Err(MemoryError::NestedRefused { .. }) => return Ok(None),
                    Err(error) => return Err(error),
                }
            }
            None => gpa,
        };
        physical.line(gpa, bytes)
    }

    /// The value a control block names this guest's memory by.
    #[must_use]
    pub const fn nested_cr3(&self) -> PhysAddr {
        self.nested_cr3
    }

    /// The tag this guest's cached translations carry.
    #[must_use]
    pub const fn asid(&self) -> Asid {
        self.asid
    }

    /// The identifiers this guest's own guests are tagged out of, or `None`
    /// where it may not run any.
    #[must_use]
    pub const fn l2_asids(&self) -> Option<AsidBlock> {
        self.l2_asids
    }

    /// The nested tables composed for this guest's guests, or `None` where it
    /// may not run any.
    #[must_use]
    pub fn composing(&self) -> Option<Composing<'_>> {
        Some(Composing {
            npt: &self.npt,
            composer: self.composer.as_ref()?,
        })
    }

    /// Logs what the guest is, which is its memory and its tags and nothing
    /// else.
    pub fn describe(&self, who: &str) {
        info!("{who}: partition tagged asid {}", self.asid.number());
        if let Some(block) = self.l2_asids {
            info!(
                "{who}: its guests' guests are tagged out of {} asids from {}",
                block.count(),
                block.base()
            );
        }
        self.npt.describe(who);
        if let Some(composer) = &self.composer {
            composer.describe(&self.npt, who);
        }
        self.devices.read().describe(who);
    }
}

impl Composing<'_> {
    /// Holds the tree composed from what `key` names, building it where none
    /// is built.
    ///
    /// # Errors
    ///
    /// [`PartitionError::Npt`] if there is no frame for its root table even
    /// once frames have been reclaimed, or reclaiming them could not be
    /// finished.
    pub fn root(&self, key: RootKey) -> Result<RootRef, PartitionError> {
        Ok(self.composer.root(self.npt, key)?)
    }

    /// Lets go of a tree a slot held.
    pub fn release(&self, root: RootRef) {
        self.composer.release(self.npt, root);
    }

    /// Logs what the composed tables hold and have come to.
    pub fn describe(&self, who: &str) {
        self.composer.describe(self.npt, who);
    }

    /// Whether the tree `root` already lets the access `cause` describes
    /// reach the guest's guest's physical address `l2`.
    #[must_use]
    pub fn satisfies(&self, root: RootRef, l2: PhysAddr, cause: NestedPageFault) -> bool {
        self.composer.satisfies(root, l2, cause)
    }

    /// Starts describing an address of the guest's guest under `root`, before
    /// the guest's tables are walked for it.
    ///
    /// # Errors
    ///
    /// [`PartitionError::Npt`] if this processor cannot be given the frames a
    /// description can take, even once frames have been reclaimed.
    pub fn begin(&self, root: RootRef) -> Result<Fill, PartitionError> {
        Ok(self.composer.begin(self.npt, root)?)
    }

    /// Installs `leaf` in the tree `root`, derived from the guest's entries
    /// `chain` in a description that began as `fill`.
    ///
    /// # Errors
    ///
    /// [`PartitionError::Npt`] if `chain` and `leaf` are not what a walk of
    /// the tree's tables and a leaf a composed table can hold are, or a table
    /// could not be reached.
    pub fn install(
        &self,
        root: RootRef,
        leaf: ComposedLeaf,
        chain: &Chain,
        fill: Fill,
    ) -> Result<Installed, PartitionError> {
        Ok(self.composer.install(self.npt, root, leaf, chain, fill)?)
    }

    /// The leaf the guest's own tables describe the region `gpa` is in with,
    /// or `None` where nothing describes it yet.
    ///
    /// # Errors
    ///
    /// [`PartitionError::Npt`] if the tables could not be walked.
    pub fn leaf(&self, gpa: PhysAddr) -> Result<Option<Leaf>, PartitionError> {
        Ok(self.npt.leaf(gpa)?)
    }

    /// Takes away every composed entry derived from what the guest's write of
    /// the bytes `bytes` of its watched page `page` overwrote, now that the
    /// write has been performed.
    #[must_use]
    pub fn written(&self, page: PhysAddr, bytes: Range<u16>) -> Written {
        self.composer.written(self.npt, page, bytes)
    }

    /// Stops relying on the guest's page `page` being watched: every tree
    /// composed from it is emptied now and at every flush point from here
    /// on, and its writes are given back once nothing composed from it is
    /// left.
    pub fn forsake(&self, page: PhysAddr) {
        self.composer.forsake(self.npt, page);
    }

    /// Holds the guest's page `page` for its contents, watching its writes
    /// until it is let go of — and answers how far watching it has come, or
    /// `None` where it cannot be watched, in which case nothing is held.
    #[must_use]
    pub fn hold(&self, page: PhysAddr) -> Option<Held> {
        self.composer.hold(self.npt, page)
    }

    /// Lets go of one hold of the guest's page `page`.
    pub fn unhold(&self, page: PhysAddr) {
        self.composer.unhold(self.npt, page);
    }

    /// How many writes have been reported to pages held for their contents,
    /// and how many times watching one of them was given up: what was built
    /// out of held pages while this read some value is current for as long
    /// as it does, once watching them is in force everywhere.
    #[must_use]
    pub fn rewritten(&self) -> u64 {
        self.composer.rewritten()
    }

    /// The address a block names the tree `root` by, or `None` for a
    /// reference to no tree.
    #[must_use]
    pub fn root_address(&self, root: RootRef) -> Option<PhysAddr> {
        self.composer.root_address(root)
    }

    /// Empties the tree `root` where the guest's own tables have been made
    /// stricter since it was last emptied for that — asked on the way into
    /// the guest's guest that runs on it, after the processor has said it is
    /// entering.
    pub fn refresh(&self, root: RootRef) {
        self.composer.refresh(self.npt, root);
    }

    /// Settles the guest's pages composed tables were derived from before
    /// every processor writing them faulted: one barrier for all of them,
    /// then every composed entry derived from each compared against what the
    /// page says now, `judge` deciding for each leaf whether it is kept.
    ///
    /// `judge` is asked with the composer's locks held, and must ask nothing
    /// of the composer itself.
    ///
    /// # Errors
    ///
    /// [`PartitionError::Npt`] if a processor did not leave the guest, which
    /// leaves the pages unsettled.
    pub fn settle_pending(
        &self,
        judge: impl FnMut(Shadowed) -> bool,
    ) -> Result<(), PartitionError> {
        Ok(self.composer.settle_pending(self.npt, judge)?)
    }

    /// Compares every composed entry derived from a page of the guest's that
    /// is unsynced against what the page says now, at a point at which the
    /// guest is entitled to see its edits: `judge` decides for each leaf
    /// whether it is kept, and a page whose entries were all kept is watched
    /// again.
    ///
    /// `judge` is asked with the composer's locks held, and must ask nothing
    /// of the composer itself.
    pub fn sync(&self, judge: impl FnMut(Shadowed) -> bool) {
        self.composer.sync(self.npt, judge);
    }

    /// Answers a point at which the guest is entitled to see its edits to
    /// the tables the tree `root` is composed from: the tree is emptied where
    /// something of them could not be watched.
    pub fn flush(&self, root: RootRef) {
        self.composer.flush(self.npt, root);
    }

    /// Answers an all-address-space flush point for this guest's composed
    /// trees, including cached trees no slot holds: every tree whose source
    /// could not be watched is emptied. Other guests' composers are untouched.
    pub fn flush_all(&self) {
        self.composer.flush_all(self.npt);
    }
}

/// How the interrupt controllers' register page is withheld from the
/// hardware.
///
/// What the machine's hardware delivery asks of this guest's memory when it
/// stops trusting the hardware: the page has been described by the sink the
/// hardware's redirection needs since boot, and from now on describes nothing,
/// so that every access to it faults and is answered by the controller model.
impl GuestMemory for Partition {
    /// Withholds the page and makes every processor stop using the description
    /// it replaced.
    ///
    /// A barrier that could not reach every processor leaves the page withheld
    /// with some processor possibly still holding the translation it replaced.
    /// That processor is one still inside the guest, still armed, and
    /// translating the page through to its own register page — which is what
    /// the model would answer — and the entry that disarms it discards this
    /// guest's translations first.
    fn withhold_register_page(&self) -> bool {
        let page = vlapic::apic_page();
        match self
            .npt
            .withhold(page)
            .and_then(|change| self.npt.barrier(change))
        {
            Ok(()) => true,
            Err(cause) => {
                error!(
                    "partition: the controllers' register page at {page:#x} could not be withheld:                      {cause}"
                );
                false
            }
        }
    }
}

/// The machine's supply of address space identifiers.
///
/// One supply for the machine rather than one per guest, because identifiers
/// are what keeps two guests' cached translations apart: an allocator per guest
/// would hand every guest the same first identifier and defeat the whole point.
/// Sized on first use from what the processor reports, which is fixed at reset
/// and the same on every processor of a package.
///
/// # Errors
///
/// [`PartitionError::NoSvm`] on a processor with no virtualization extension,
/// which is one that tags nothing because it runs no guest.
pub fn asids() -> Result<&'static Asids, PartitionError> {
    let svm = processor::svm().ok_or(PartitionError::NoSvm)?;
    Ok(ASIDS.call_once(|| Asids::new(svm.asids)))
}

/// What the processor said it supports, read on first use.
static ASIDS: Once<Asids> = Once::new();

/// Why a guest could not be established, joined or repaired.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum PartitionError {
    /// The processor has no virtualization extension, so there is nothing to
    /// build a guest on.
    #[error("this processor has no virtualization extension")]
    NoSvm,
    /// Every address space identifier the processor supports has been handed
    /// out.
    #[error("all {count} address space identifiers are in use")]
    OutOfAsids {
        /// How many the processor supports, the host's own included.
        count: u32,
    },
    /// A device was offered for a region nothing describes as one this
    /// hypervisor answers for, so there is no name to register it under.
    #[error("nothing describes guest physical {gpa:#x} as a region this hypervisor answers for")]
    Unnamed {
        /// Where the region was said to begin.
        gpa: u64,
    },
    /// A temporary page trap was requested after other processors came online,
    /// or before the bootstrap processor attached.
    #[error("temporary page trapping requires exactly one online processor")]
    TemporaryBootstrap,
    /// A temporary trap was requested for something other than unclaimed,
    /// identity-backed RAM.
    #[error("guest physical {gpa:#x} is not unclaimed identity-backed RAM")]
    TemporaryPage {
        /// The page that could not be trapped.
        gpa: u64,
    },
    /// A token belongs to another partition or its trap no longer matches
    /// the region recorded for its page.
    #[error("the temporary trap at guest physical {gpa:#x} no longer matches its ownership")]
    TemporaryOwnership {
        /// The page whose ownership could not be confirmed.
        gpa: u64,
    },
    /// The host mapping needed to validate a temporary RAM page could not
    /// be walked.
    #[error(transparent)]
    Paging(#[from] paging::PagingError),
    /// A device could not be registered for a region.
    #[error(transparent)]
    Mmio(#[from] MmioError),
    /// The guest's memory could not be described.
    #[error(transparent)]
    Npt(#[from] NptError),
    /// A processor could not be prepared to run the guest.
    #[error(transparent)]
    Vcpu(#[from] VcpuError),
    /// The guest's interrupt structures could not be reached.
    #[error(transparent)]
    Vlapic(#[from] VlapicError),
}

/// Which processor is running this, as the nested tables name one.
///
/// Read rather than handed in, because a processor's position in the machine's
/// roster is a fact only that processor can answer for. One load through the
/// `GS` base, which is what a hook on the world switch may afford.
fn here() -> CpuIndex {
    // SAFETY: every processor attaches immediately after installing its
    // descriptor tables and before it is given a control block, so a processor
    // entering or leaving a guest has attached — and nothing in this image
    // loads a segment selector into `GS` afterwards, which is the one thing
    // that would zero the base again.
    unsafe { cpu::current() }.index()
}
