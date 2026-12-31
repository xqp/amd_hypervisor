//! The hypercall a guest makes into this hypervisor, and how it is answered.
//!
//! One instruction, `VMMCALL`, already intercepted for the portal's sake — and
//! the portal is not its only user. A guest that wants to know what this
//! hypervisor is doing with its interrupt controllers has no other way to ask:
//! the controllers are emulated, so nothing inside the guest can read the state
//! the host is keeping, and `CPUID` deliberately says there is no hypervisor to
//! ask in the first place.
//!
//! # Which use of the instruction this is
//!
//! Decided by the command register alone, and by a selector in it that no small
//! number could be arrived at by accident. A word without it is not this
//! interface's, and this module says nothing about it — the portal's own
//! notifications travel through the same instruction, and so may anything else
//! in the guest.
//!
//! # Any privilege level
//!
//! The architecture puts no privilege restriction on the instruction, so the
//! call arrives here from ring three exactly as it does from ring zero, and
//! nothing below asks which. That is the point: a debugging tool inside the
//! guest needs no driver, and a hypervisor that refused ring three would be
//! inventing a restriction the architecture does not have.
//!
//! What that costs is that any process in the guest — or in a guest of the
//! guest's, which reaches here the same way — can read the guest's own
//! controllers and the blocks and tables it and its guests are run with.
//! Nothing a dump does writes anything the caller does not already own: every
//! value in a dump is state of the guest's own or of the hardware serving it,
//! and the buffer is memory the caller named and is checked to be its to
//! write. Some of those values are addresses of this hypervisor's own pages —
//! the register page and tables hardware delivery runs on, the composed tables
//! and permission maps a guest's guest runs with — which a guest can name but
//! not reach.
//!
//! The memory commands ([`guest_memory`]) are the exception, and are meant to
//! be: they read and write any memory of the guest's the caller names, which
//! at ring three is every process's. What they cannot reach is the
//! hypervisor's, unless the image trusts its guest.
//!
//! # Nothing here may stop the guest
//!
//! Every failure is a [`Status`] in the guest's own answer register: a buffer
//! that cannot be reached, a part of the machine the host could not read, a
//! version of the interface this build does not implement. The guest is stepped
//! over the instruction either way and carries on.

use core::{
    mem::offset_of,
    sync::atomic::{AtomicU64, Ordering},
};

use ::crash::Cause;
use apic::{LocalApic, Source};
use descriptors::Vector;
use hypercall::{
    ABSENT, Answer, ApicDump, Arguments, Avic, AvicFlags, BANK_SLOTS, ClockSource, Command,
    DebtKind, Decoded, DetourDump, DetourInstall, DetourRemove, Dump, DumpHeader, Emulated,
    EmulatedFlags, Exits, GuestFlags, Header, Hypercalls, InjectBlock, InjectEvent, InjectResult,
    KprobeDump, KprobeInstall, KprobeRemove, LOGICAL_ENTRIES, LVT_ENTRIES, LogDump, LogPresent,
    LogRequest, MACHINE_CODES, MAX_EVENTS, MAX_PROCESSES, MachineDump, MachinePresent, Memory,
    Mode, NESTED_CODES, NestedBlock, NestedCounts, NestedDump, NestedExits, NestedFormat,
    NestedGuest, NestedPresent, NestedSlot, NtosDump, NtosLayout, NtosLevel, NtosPresent,
    NtosProcess, NtosTracking, PAGE_BYTES, PHYSICAL_ENTRIES, Present, Real, RealFlags, Request,
    SOURCES, SPARSE_CODES, STATUSES, SlotFlags, SourceState, SparseCount, Startup, Status, Time,
    TimeFlags, TimerMode, UNKNOWN, VtpmDump, VtpmNv, VtpmNvPresent, VtpmPresent, Wire, XhciDump,
    XhciList,
};
use log::trace;
use memory::{Linear, NestedTables, Viewed, Written};
use nested::{Nested, census::INTERCEPTED_CODES};
use npt::nested::NptFormat;
use paging::chunk;
use partition::{Addressing, AsidBlock, Partition};
use svm::{ControlArea, avic::PhysicalApicEntry};
use vcpu::{AuxiliarySlot, Flow, Vcpu};
use vlapic::{Acceleration, Face, Ledger, Snapshot, StartupPhase, State, Timing};

use crate::{
    census::{Census, DENSE, SPARSE},
    deliver::Deliver,
    guest_memory,
    instruction::Completion,
    mice, tpm,
};

/// Answers an intercepted `VMMCALL` that is one of this hypervisor's own
/// hypercalls, or says that it is not one.
///
/// `None` is the whole of what this module does about an instruction that
/// carries no selector of this interface, and it is not a refusal: it says the
/// exit belongs to somebody else, and the caller goes on to whatever else in
/// the guest issues the instruction.
///
/// `tables` is the guest's nested tables for its guest where that guest is
/// the caller and runs with nested paging of the guest's, which is what the
/// addresses it names are translated by. `sources` is what the dumps beyond
/// the interrupt controllers' are read out of.
pub(crate) fn exit(
    vcpu: &mut Vcpu,
    partition: &Partition,
    tables: Option<NestedTables>,
    sources: Sources<'_>,
    deliver: &mut impl Deliver,
    completed: Completion,
) -> Option<Flow> {
    let (command, first, second) = (vcpu.save().rax, vcpu.registers().rdi, vcpu.registers().rsi);
    let arguments = Arguments {
        first,
        second,
        third: vcpu.registers().rdx,
        fourth: vcpu.registers().r8,
        fifth: vcpu.registers().r9,
    };
    let status = match hypercall::decode(command, arguments) {
        Decoded::Foreign => return None,
        // Answered before anything is traced or counted: these calls are the
        // interface's hot path, and the counts below are a cache line every
        // processor writes.
        Decoded::Memory(request) => {
            let reply = guest_memory::serve(vcpu, partition, tables, &request);
            let answered = match reply.answer {
                Answer::Status(status) => status.word(),
                Answer::Unknown(word) => word,
            };
            let registers = vcpu.registers_mut();
            registers.rdx = reply.value;
            registers.rcx = reply.extent;
            vcpu.save_mut().rax = answered;
            completed.apply(vcpu, deliver);
            return Some(Flow::Resume);
        }
        Decoded::Refused(status) => status,
        Decoded::Request(request) => serve(vcpu, partition, tables, sources, request),
    };
    // Traced rather than reported, at every level of severity, because how often
    // this happens is the guest's choice: the instruction has no privilege
    // restriction, so any process in the guest can reach here as fast as it can
    // take an exit, and a line each would be a denial of service through a
    // machine-wide serial lock.
    trace!("exits: a guest hypercall {command:#018x} was answered with {status:?}");
    // A `u64` of calls is past wrapping by any rate a guest can make them.
    if let Some(answered) = usize::try_from(status.word())
        .ok()
        .and_then(|index| ANSWERED.get(index))
    {
        answered.fetch_add(1, Ordering::Relaxed);
    }
    vcpu.save_mut().rax = status.word();
    completed.apply(vcpu, deliver);
    Some(Flow::Resume)
}

/// What the dumps beyond the interrupt controllers' are read out of: the
/// calling processor's own records, which only its exit path holds.
#[derive(Clone, Copy)]
pub(crate) struct Sources<'a> {
    /// This processor's share of the guest's own guests, where the guest may
    /// run any.
    pub(crate) nested: Option<&'a Nested>,
    /// This processor's counts of its guest's exits.
    pub(crate) census: &'a Census,
}

/// How many hypercalls have been answered with each status, on every
/// processor, indexed by the status's word.
///
/// The machine's rather than a processor's, because nothing about a call
/// belongs to the processor it arrived on, and kept where every processor
/// reaches it for the same reason. The cost is one relaxed atomic addition per
/// call on a line every processor may write, which only a guest making calls
/// as fast as it can would notice — and it is the guest's own calls it would
/// be slowing. An instruction that is not this interface's is not counted at
/// all, so nothing else that uses `VMMCALL` pays for this. The memory commands
/// are not counted either, being the calls a debugger makes as fast as it can.
static ANSWERED: [AtomicU64; STATUSES] = [const { AtomicU64::new(0) }; STATUSES];

/// Serves one validated request.
fn serve(
    vcpu: &Vcpu,
    partition: &Partition,
    tables: Option<NestedTables>,
    sources: Sources<'_>,
    request: Request,
) -> Status {
    match request.command {
        Command::APIC_DUMP => apic_dump(vcpu, partition, tables, request),
        Command::NESTED_DUMP => nested_dump(vcpu, partition, tables, sources.nested, request),
        Command::MACHINE_DUMP => machine_dump(vcpu, partition, tables, sources, request),
        Command::VTPM_DUMP => vtpm_dump(vcpu, partition, tables, request),
        Command::VTPM_NV_READ => vtpm_nv_read(vcpu, partition, tables, request),
        Command::XHCI_ENUMERATE => xhci_enumerate(vcpu, partition, tables, request),
        Command::XHCI_INJECT => xhci_inject(vcpu, partition, tables, request),
        Command::XHCI_DUMP => xhci_dump(vcpu, partition, tables, request),
        Command::NTOS_INITIALIZE => ntos_initialize(vcpu, partition, tables, request),
        Command::NTOS_TRACK => ntos_track(vcpu, partition, tables, sources, request),
        Command::NTOS_UNTRACK => ntos_untrack(vcpu, partition, tables, request),
        Command::NTOS_DUMP => ntos_dump(vcpu, partition, tables, request),
        Command::KPROBE_INSTALL => kprobe_install(vcpu, partition, tables, request),
        Command::KPROBE_REMOVE => kprobe_remove(vcpu, partition, tables, request),
        Command::KPROBE_CLEAR => kprobe_clear(vcpu, partition, tables, request),
        Command::KPROBE_DUMP => kprobe_dump(vcpu, partition, tables, request),
        Command::DETOUR_INSTALL => detour_install(vcpu, partition, tables, request),
        Command::DETOUR_REMOVE => detour_remove(vcpu, partition, tables, request),
        Command::DETOUR_CLEAR => detour_clear(vcpu, partition, tables, request),
        Command::DETOUR_DUMP => detour_dump(vcpu, partition, tables, request),
        Command::LOG_DUMP => log_dump(vcpu, partition, tables, request),
        Command::STOP => stop(vcpu, partition, sources.nested),
        #[cfg(not(feature = "no-crash"))]
        Command::HANG => {
            if config::TRUSTED_GUEST && config::CRASH && crash::watchdog::testable() {
                crash::watchdog::test_hang();
            }
            Status::Denied
        }
        // Every command this interface defines is answered above. One that
        // reached here would be a command the shared decoder accepted and this
        // did not, which is a disagreement inside this hypervisor rather than
        // anything a guest did.
        _ => Status::UnknownCommand,
    }
}

/// Stops the machine with a report, as a failure would, for a guest the image
/// trusts with the machine: the way to see a stop work before one is needed.
///
/// Refused in every other image, because any process of the guest can make
/// the call, and in one built with `no-crash`, which has no report to show.
fn stop(vcpu: &Vcpu, partition: &Partition, nested: Option<&Nested>) -> Status {
    if !config::TRUSTED_GUEST || !config::CRASH {
        return Status::Denied;
    }
    crate::stop::stop(partition, nested, vcpu, Cause::Requested)
}

/// Writes everything the calling processor's interrupt controllers hold into
/// the buffer the guest named.
///
/// The state is gathered before the guest's memory is reached at all, so that
/// what a dump holds is as near one instant as several dozen independent reads
/// can be, and so that nothing is being read while the nested tables are
/// locked.
fn apic_dump(
    vcpu: &Vcpu,
    partition: &Partition,
    tables: Option<NestedTables>,
    request: Request,
) -> Status {
    let snapshot = vlapic::snapshot().ok();
    let real = real();
    copy_out(
        vcpu,
        partition,
        tables,
        request,
        size_of::<ApicDump>(),
        |buffer| fill(buffer, vcpu, snapshot.as_ref(), real.as_ref()),
    )
}

/// Writes a dump of `bytes` into the buffer `request` names, through `fill`,
/// and
/// answers with what the guest is owed.
///
/// The order is what makes a partly written dump unreadable. The whole of the
/// buffer is checked first, `fill` writes every section that could be read
/// next, and the header — which says which of them landed — last. So a reader
/// that finds the magic knows the sections the header claims are really there,
/// and one that finds a refusal knows nothing was written at all.
///
/// The buffer is the caller's own linear address at whichever level the caller
/// runs: the guest's, through its own page tables; or its guest's, through
/// that guest's page tables and then the guest's nested tables `tables`. So
/// what a refusal means is the same at both levels: [`Status::Unreachable`]
/// where some page of the buffer is not translated by the tables on the way —
/// the guest's guest's own, or the guest's nested tables for it not mapping it
/// or not letting it be written — or where the guest's memory it lands in has
/// not been described yet; [`Status::Unwritable`] where it lands in memory that
/// is not the guest's to write; and [`Status::Faulted`] where that changed
/// while it was being written.
fn copy_out(
    vcpu: &Vcpu,
    partition: &Partition,
    tables: Option<NestedTables>,
    request: Request,
    bytes: usize,
    fill: impl FnOnce(&Buffer<'_>) -> Result<(), Status>,
) -> Status {
    partition.with_running_memory(tables, Addressing::from_vcpu(vcpu), |guest| {
        let buffer = Buffer {
            guest,
            at: request.buffer,
        };
        match buffer.reserved(bytes).and_then(|()| fill(&buffer)) {
            Ok(()) => Status::Ok,
            Err(status) => status,
        }
    })
}

/// Fills an interrupt-controller dump into a buffer already checked whole.
///
/// # Errors
///
/// [`Status::Faulted`] where the buffer stopped being the guest's to write
/// while it was being written.
fn fill(
    buffer: &Buffer<'_>,
    vcpu: &Vcpu,
    snapshot: Option<&Snapshot>,
    real: Option<&Real>,
) -> Result<(), Status> {
    let mut present = Present::empty();
    if let Some(snapshot) = snapshot {
        buffer.section(offset_of!(ApicDump, emulated), emulated(snapshot).wire())?;
        present |= Present::EMULATED;
    }
    if let Some(real) = real {
        buffer.section(offset_of!(ApicDump, real), real.wire())?;
        present |= Present::REAL;
    }
    if backing(buffer)? {
        present |= Present::BACKING;
    }
    let physical = physical(buffer)?;
    if physical.is_some() {
        present |= Present::PHYSICAL;
    }
    let logical = logical(buffer)?;
    if logical.is_some() {
        present |= Present::LOGICAL;
    }
    // After the two tables, because the section carries how many entries of each
    // of them really landed.
    let acceleration = snapshot.and_then(|snapshot| snapshot.acceleration);
    let avic = avic(vcpu, acceleration, physical, logical);
    buffer.section(offset_of!(ApicDump, avic), avic.wire())?;
    present |= Present::AVIC;
    let header = header(vcpu, snapshot, present);
    buffer.section(offset_of!(ApicDump, header), header.wire())
}

/// Where a dump is being written, and how a section gets there.
struct Buffer<'a> {
    /// The calling guest's memory, at the addresses that guest itself uses.
    guest: Linear<'a, Viewed<'a>>,
    /// Where in it the dump goes.
    at: u64,
}

impl Buffer<'_> {
    /// Whether `bytes` of the buffer, the whole of a dump, are the guest's own
    /// memory to write.
    ///
    /// Asked once, before a byte is written, and it is what stands between a
    /// guest and the rest of the machine: the address is a number out of a
    /// guest register, so nothing but this says it names memory the guest
    /// owns. The walk answers both halves of the question — the guest's own
    /// tables have to translate every page of the range, and the nested
    /// tables have to let the guest write what they translate to, which the
    /// pages standing in for hypervisor memory do not.
    ///
    /// # Errors
    ///
    /// [`Status::Unwritable`] where the range is not the guest's to write, or
    /// [`Status::Unreachable`] where its own tables do not describe it.
    fn reserved(&self, bytes: usize) -> Result<(), Status> {
        match self.guest.writable(self.at, bytes) {
            Ok(true) => Ok(()),
            Ok(false) => Err(Status::Unwritable),
            Err(_) => Err(Status::Unreachable),
        }
    }

    /// Reads `into.len()` bytes of the guest's memory at `at`.
    ///
    /// # Errors
    ///
    /// [`Status::Unreachable`] where the guest's own tables do not translate
    /// the range, or the memory it lands in has not been described yet.
    fn fetch(&self, at: u64, into: &mut [u8]) -> Result<(), Status> {
        self.guest.read(at, into).map_err(|_| Status::Unreachable)
    }

    /// Writes a dump whole: everything after its header, and then the header,
    /// so that a reader that finds the header knows the rest is there.
    ///
    /// # Errors
    ///
    /// As [`Buffer::section`].
    fn dump<D: Dump + Wire>(&self, dump: &D) -> Result<(), Status> {
        let bytes = dump.wire();
        let header = size_of::<DumpHeader<D::Present>>();
        self.section(header, &bytes[header..])?;
        self.section(0, &bytes[..header])
    }

    /// Writes one section at its own offset in the dump.
    ///
    /// # Errors
    ///
    /// [`Status::Faulted`] if the range stopped being the guest's to write
    /// since [`Buffer::reserved`] said it was, which only another processor
    /// of the same guest can have arranged. The dump is abandoned rather
    /// than finished around the hole, and what is never written is the
    /// header.
    fn section(&self, offset: usize, bytes: &[u8]) -> Result<(), Status> {
        match self.guest.write(self.at.wrapping_add(offset as u64), bytes) {
            Ok(Written::Committed) => Ok(()),
            Ok(Written::Discarded) | Err(_) => Err(Status::Faulted),
        }
    }
}

/// What a buffer says it is, and which sections of it were filled in.
fn header(vcpu: &Vcpu, snapshot: Option<&Snapshot>, present: Present) -> Header {
    Header::new(
        present,
        snapshot.map_or(0, |snapshot| count(snapshot.index)),
        snapshot.map_or(0, |snapshot| snapshot.apic_id),
        u32::from(vcpu.save().cpl),
        snapshot.map_or(0, |snapshot| count(snapshot.processors)),
    )
}

/// The emulated controller's section, out of the snapshot the controller's own
/// crate took.
fn emulated(snapshot: &Snapshot) -> Emulated {
    let mut emulated = Emulated {
        base: snapshot.base,
        command: snapshot.command,
        timer_deadline: snapshot.timer_deadline,
        timer_frequency: snapshot.timer_frequency,
        epoch: snapshot.epoch,
        flags: flags(snapshot.state),
        mode: face(snapshot.face).word(),
        id: snapshot.id,
        xapic_id: snapshot.xapic_id,
        version: snapshot.version,
        task_priority: u32::from(snapshot.task_priority.get()),
        processor_priority: u32::from(snapshot.processor_priority.get()),
        arbitration_priority: u32::from(snapshot.arbitration_priority.get()),
        logical_destination: snapshot.logical_destination,
        destination_format: snapshot.destination_format,
        spurious: snapshot.spurious,
        error_status: snapshot.error_status,
        timer_divide: snapshot.timer_divide,
        timer_initial: snapshot.timer_initial,
        timer_remaining: snapshot.timer_remaining,
        timer_mode: timing(snapshot.timing).word(),
        requested_count: snapshot.requested_count,
        in_service_count: snapshot.in_service_count,
        requested: vector(snapshot.requested),
        deliverable: vector(snapshot.nomination.deliverable),
        blocked: vector(snapshot.nomination.blocked),
        startup: startup(snapshot.startup).word(),
        startup_page: snapshot
            .startup_page
            .map_or(ABSENT, |page| u32::from(page.number())),
        lvt: snapshot.lvt,
        request: snapshot.request,
        in_service: snapshot.in_service,
        trigger_mode: snapshot.trigger_mode,
        external: snapshot.external,
        arrivals: snapshot.counted.arrivals,
        level: snapshot.counted.level,
        declined: snapshot.counted.declined,
        dropped: snapshot.counted.dropped,
        clamped: snapshot.counted.clamped,
        kicks: snapshot.counted.kicks,
        nudges: snapshot.counted.nudges,
        // The debts are the one part of the section that is not the same shape on
        // every machine, and they are filled in below.
        ..Emulated::default()
    };
    // Only one of the two arms of the ledger has anything to say, and which of
    // them a controller has was decided by what the machine's own controller can
    // do — so the fields of the other stay as the default leaves them, which the
    // interface documents as belonging to the arm that is not this one.
    match snapshot.ledger {
        Ledger::Deferred {
            owed,
            released,
            abandoned,
            strandings,
            phantoms,
        } => {
            emulated.debt_kind = DebtKind::Deferred.word();
            emulated.debts_owed = owed;
            emulated.debts_released = released;
            emulated.debts_abandoned = abandoned;
            emulated.debts_strandings = strandings;
            emulated.debts_phantoms = phantoms;
        }
        Ledger::Immediate {
            owed,
            blocked,
            blockings,
        } => {
            emulated.debt_kind = DebtKind::Immediate.word();
            emulated.debts_owed = owed;
            emulated.debts_blocked = blocked;
            emulated.debts_blockings = blockings;
        }
    }
    emulated
}

/// The machine's own controller, as far as this hypervisor's driver can read
/// one.
///
/// `None` where it cannot be reached at all, which is a processor whose
/// controller has not been switched on — nothing a running guest can be on, and
/// reported as an absent section rather than as a controller holding nothing.
fn real() -> Option<Real> {
    let local = apic::local().ok()?;
    let timer = local.timer();
    let extended = local.extended();
    let deadline = timer.deadline().ok();
    let mut flags = RealFlags::empty();
    flags.set(RealFlags::DEADLINE, deadline.is_some());
    flags.set(RealFlags::EXTENDED, extended.usable());
    Some(Real {
        flags,
        timer_deadline: deadline.unwrap_or(0),
        mode: match local.mode() {
            apic::Mode::XApic => Mode::XApic,
            apic::Mode::X2Apic => Mode::X2Apic,
        }
        .word(),
        id: local.id().get(),
        version: local.version(),
        entries: local.entries(),
        logical_destination: local.logical_destination(),
        extended: extended.bits(),
        timer_mode: match timer.mode() {
            Some(apic::TimerMode::OneShot) => TimerMode::OneShot,
            Some(apic::TimerMode::Periodic) => TimerMode::Periodic,
            Some(apic::TimerMode::Deadline) => TimerMode::Deadline,
            None => TimerMode::Reserved,
        }
        .word(),
        timer_initial: timer.initial(),
        timer_remaining: timer.remaining(),
        in_service_top: vector(local.in_service_top()),
        in_service: scan(|vector| local.in_service(vector)),
        trigger_mode: scan(|vector| local.arrived_level(vector)),
        sources: core::array::from_fn(|index| source(local, Source::ALL[index])),
    })
}

/// One bank of the real controller, a vector at a time.
///
/// The driver answers one bit per call and offers no way to read a whole slot,
/// so a bank costs two hundred and fifty-six register reads. That is what a
/// diagnostic pays for state nothing on the delivery path needs, and it is paid
/// only when a guest asks for a dump.
fn scan(held: impl Fn(Vector) -> bool) -> [u32; BANK_SLOTS] {
    let mut bank = [0; BANK_SLOTS];
    for number in 0..=u8::MAX {
        if held(Vector::new(number)) {
            let slot = usize::from(number) / u32::BITS as usize;
            bank[slot] |= 1 << (u32::from(number) % u32::BITS);
        }
    }
    bank
}

/// What the driver can say about one of the real controller's own sources.
fn source(local: LocalApic, source: Source) -> SourceState {
    let Ok(entry) = local.source(source) else {
        return SourceState::empty();
    };
    let mut state = SourceState::READ;
    state.set(SourceState::MASKED, entry.is_masked());
    state.set(SourceState::PENDING, entry.pending());
    state.set(SourceState::REMOTE_IRR, entry.remote_irr());
    state
}

/// The state of hardware delivery: what this processor's control block was
/// entered with, and what the machine built and whether it still trusts it.
///
/// A processor's block follows the machine at its next entry, so a reader
/// finding the two disagreeing has caught that one run.
fn avic(
    vcpu: &Vcpu,
    acceleration: Option<Acceleration>,
    physical: Option<usize>,
    logical: Option<usize>,
) -> Avic {
    let control = vcpu.control();
    let block = control.interrupt_control;
    let face = avic::face(vcpu);
    let entry = acceleration
        .and_then(|acceleration| acceleration.entry)
        .map(PhysicalApicEntry::from_bits);
    let mut flags = AvicFlags::empty();
    flags.set(AvicFlags::PROVISIONED, acceleration.is_some());
    flags.set(AvicFlags::ACCELERATED, face.is_some());
    flags.set(AvicFlags::WIDER_FACE, face == Some(avic::Face::X2Avic));
    flags.set(AvicFlags::BLOCK_ENABLE, block.avic_enable());
    flags.set(AvicFlags::BLOCK_X2_ENABLE, block.x2avic_enable());
    flags.set(AvicFlags::X2APIC_OFFERED, vlapic::x2apic_offered());
    flags.set(
        AvicFlags::IPI_VIRTUAL,
        acceleration.is_some_and(|acceleration| acceleration.ipi_virtual),
    );
    flags.set(
        AvicFlags::DEMOTED,
        acceleration.is_some_and(|acceleration| acceleration.demoted),
    );
    flags.set(
        AvicFlags::WITHHELD,
        acceleration.is_some_and(|acceleration| acceleration.withheld),
    );
    flags.set(
        AvicFlags::ENTRY_VALID,
        entry.is_some_and(|entry| entry.valid()),
    );
    flags.set(
        AvicFlags::ENTRY_RUNNING,
        entry.is_some_and(|entry| entry.is_running()),
    );
    // What the table describes against what a dump can hold: a reader that was
    // handed the first five hundred entries of a longer table has to be told that
    // is what it has.
    let described = acceleration.map_or(0, |acceleration| usize::from(acceleration.max_index) + 1);
    flags.set(
        AvicFlags::PHYSICAL_TRUNCATED,
        physical.is_some_and(|entries| entries < described),
    );
    Avic {
        flags,
        apic_bar: control.avic_apic_bar,
        backing_page: control.avic_backing_page,
        register_page: address(vlapic::register_page().ok()),
        logical_table: control.avic_logical_table,
        physical_table: control.avic_physical_table.address().as_u64(),
        policy_physical_table: address(
            acceleration.map(|acceleration| acceleration.physical_table),
        ),
        policy_logical_table: address(acceleration.map(|acceleration| acceleration.logical_table)),
        max_index: u32::from(control.avic_physical_table.max_index()),
        policy_max_index: acceleration.map_or(0, |acceleration| u32::from(acceleration.max_index)),
        physical_entries: count(physical.unwrap_or(0)),
        logical_entries: count(logical.unwrap_or(0)),
    }
}

/// Copies this processor's register page into the dump, and says whether it
/// landed.
///
/// # Errors
///
/// As [`Buffer::section`]. A page the host could not reach is not an error at
/// all: the section is left absent.
fn backing(buffer: &Buffer<'_>) -> Result<bool, Status> {
    let mut page = [0; PAGE_BYTES];
    if vlapic::read_register_page(&mut page).is_err() {
        return Ok(false);
    }
    buffer.section(offset_of!(ApicDump, backing), &page)?;
    Ok(true)
}

/// Copies the physical table's entries into the dump, and says how many landed
/// — `None` on a machine that built no table.
///
/// # Errors
///
/// As [`backing`].
fn physical(buffer: &Buffer<'_>) -> Result<Option<usize>, Status> {
    let mut entries = [0; PHYSICAL_ENTRIES];
    let copied = vlapic::read_physical_table(&mut entries);
    if copied == 0 {
        return Ok(None);
    }
    let mut bytes = [0; PHYSICAL_ENTRIES * size_of::<u64>()];
    let (words, _) = bytes.as_chunks_mut::<{ size_of::<u64>() }>();
    for (word, entry) in words.iter_mut().zip(&entries[..copied]) {
        *word = entry.to_le_bytes();
    }
    buffer.section(
        offset_of!(ApicDump, physical),
        &bytes[..copied * size_of::<u64>()],
    )?;
    Ok(Some(copied))
}

/// Copies the logical table's entries into the dump, and says how many landed
/// — `None` on a machine that built no table.
///
/// # Errors
///
/// As [`backing`].
fn logical(buffer: &Buffer<'_>) -> Result<Option<usize>, Status> {
    let mut entries = [0; LOGICAL_ENTRIES];
    let copied = vlapic::read_logical_table(&mut entries);
    if copied == 0 {
        return Ok(None);
    }
    let mut bytes = [0; LOGICAL_ENTRIES * size_of::<u32>()];
    let (words, _) = bytes.as_chunks_mut::<{ size_of::<u32>() }>();
    for (word, entry) in words.iter_mut().zip(&entries[..copied]) {
        *word = entry.to_le_bytes();
    }
    buffer.section(
        offset_of!(ApicDump, logical),
        &bytes[..copied * size_of::<u32>()],
    )?;
    Ok(Some(copied))
}

/// Writes what the calling processor holds for its guest's guests into the
/// buffer the caller named.
///
/// `nested` is that processor's share of them, where the guest may run guests
/// at all; where it may not, only the header is written, naming no section.
/// What is read is read before the guest's memory is reached, as for every
/// dump.
fn nested_dump(
    vcpu: &Vcpu,
    partition: &Partition,
    tables: Option<NestedTables>,
    nested: Option<&Nested>,
    request: Request,
) -> Status {
    let mut dump = NestedDump::zeroed();
    let mut present = NestedPresent::empty();
    if let Some(nested) = nested {
        dump.guest = nested_guest(vcpu, partition, nested);
        present |= NestedPresent::GUEST;
        // Only where the caller is the guest's guest: the guest's own call is
        // made with no guest of its running here, and no slot or block is the
        // one it runs in.
        if let Some(slot) = nested.inner() {
            dump.slot = nested_slot(partition, nested, slot);
            present |= NestedPresent::SLOT;
            if vcpu.selected() == nested.slot(slot).block() {
                dump.block = nested_block(vcpu.control());
                present |= NestedPresent::BLOCK;
            }
        }
        let counts = nested.counts();
        dump.counts = nested_counts(counts);
        dump.codes = counts.codes;
        present |= NestedPresent::COUNTS;
    }
    let header = dump_header::<NestedDump>(vcpu, present);
    copy_out(
        vcpu,
        partition,
        tables,
        request,
        size_of::<NestedDump>(),
        |buffer| {
            for (flag, offset, bytes) in [
                (
                    NestedPresent::GUEST,
                    offset_of!(NestedDump, guest),
                    dump.guest.wire(),
                ),
                (
                    NestedPresent::SLOT,
                    offset_of!(NestedDump, slot),
                    dump.slot.wire(),
                ),
                (
                    NestedPresent::BLOCK,
                    offset_of!(NestedDump, block),
                    dump.block.wire(),
                ),
                (
                    NestedPresent::COUNTS,
                    offset_of!(NestedDump, counts),
                    dump.counts.wire(),
                ),
                (
                    NestedPresent::COUNTS,
                    offset_of!(NestedDump, codes),
                    dump.codes.wire(),
                ),
            ] {
                if present.contains(flag) {
                    buffer.section(offset, bytes)?;
                }
            }
            buffer.section(offset_of!(NestedDump, header), header.wire())
        },
    )
}

/// The guest's own state as a hypervisor on this processor.
fn nested_guest(vcpu: &Vcpu, partition: &Partition, nested: &Nested) -> NestedGuest {
    let svm = nested.svm();
    let mut flags = GuestFlags::empty();
    flags.set(GuestFlags::SVME, svm.enabled());
    flags.set(GuestFlags::GIF, svm.gif());
    flags.set(GuestFlags::COMPOSER, partition.composing().is_some());
    flags.set(GuestFlags::INNER, nested.inner().is_some());
    let own = vcpu.primary_control();
    let block = partition.l2_asids();
    NestedGuest {
        flags,
        host_save: svm.host_save(),
        nested_cr3: own.nested_cr3,
        asid: own.asid,
        asid_base: block.map_or(UNKNOWN, AsidBlock::base),
        asid_count: block.map_or(UNKNOWN, AsidBlock::count),
        asids_advertised: nested.asids().advertised(),
    }
}

/// What this hypervisor keeps for the guest's guest running in `slot`.
fn nested_slot(partition: &Partition, nested: &Nested, slot: AuxiliarySlot) -> NestedSlot {
    let held = nested.slot(slot);
    let paging = held.paging();
    let composed = paging
        .zip(partition.composing())
        .and_then(|(paging, composing)| composing.root_address(paging.root));
    let mut flags = SlotFlags::empty();
    for (holds, flag) in [
        (held.vmcb12().is_some(), SlotFlags::HELD),
        (paging.is_some(), SlotFlags::NESTED_PAGING),
        (
            paging.is_some_and(|paging| paging.tables.nxe),
            SlotFlags::NXE,
        ),
        (composed.is_some(), SlotFlags::COMPOSED),
        (held.asid12().is_some(), SlotFlags::ASID12),
        (held.svme(), SlotFlags::SVME),
        (held.gif(), SlotFlags::GIF),
        (held.parked(), SlotFlags::PARKED),
        (held.injected().is_some(), SlotFlags::INJECTED),
        (held.has_interrupted(), SlotFlags::INTERRUPTED),
    ] {
        flags.set(flag, holds);
    }
    NestedSlot {
        flags,
        vmcb12: held.vmcb12().map_or(0, |vmcb12| vmcb12.gpa().as_u64()),
        guest_nested_cr3: paging.map_or(0, |paging| paging.tables.root),
        composed_root: address(composed),
        msrpm12: held.msrpm12().as_u64(),
        reflect: held.route().reflected().words(),
        decide: held.route().decided().words(),
        index: slot as u32,
        format: paging.map_or(UNKNOWN, |paging| format(paging.tables.format).word()),
        asid12: held.asid12().unwrap_or(0),
        physical_bits: paging.map_or(0, |paging| u32::from(paging.tables.physical_bits)),
    }
}

/// The block the processor runs the guest's guest with, as `control` holds it.
fn nested_block(control: &ControlArea) -> NestedBlock {
    NestedBlock {
        intercepts: control.intercept_bitmap().words(),
        nested_cr3: control.nested_cr3,
        nested_paging: control.nested_paging.into_bits(),
        interrupt_control: control.interrupt_control.into_bits(),
        virtualization_control: control.virtualization_control.into_bits(),
        msr_permissions: control.msr_permissions,
        io_permissions: control.io_permissions,
        asid: control.asid,
        tlb_control: u32::from(control.tlb_control.into_bits()),
    }
}

/// What this processor has counted of its guest's guests' exits.
fn nested_counts(counts: &nested::census::Counts) -> NestedCounts {
    let [reflected, answered, unanswered] = counts.outcomes;
    let [faults_described, faults_handed, faults_served] = counts.faults;
    NestedCounts {
        exits: counts.exits,
        reflected,
        answered,
        unanswered,
        synthesized: counts.synthesized,
        entered: counts.entered,
        refused: counts.refused,
        faults_described,
        faults_handed,
        faults_served,
        flush_points: counts.flush_points,
        page_faults: counts.page_faults,
        others: counts.others,
        unarmed: counts.unarmed,
    }
}

/// The format of a guest's nested tables, as the interface names it.
fn format(format: NptFormat) -> NestedFormat {
    match format {
        NptFormat::Legacy2 { pse: false } => NestedFormat::Legacy,
        NptFormat::Legacy2 { pse: true } => NestedFormat::LegacyLarge,
        NptFormat::Pae3 => NestedFormat::Pae,
        NptFormat::Long4 => NestedFormat::Long4,
        NptFormat::Long5 => NestedFormat::Long5,
    }
}

/// Writes the machine's own numbers into the buffer the caller named.
///
/// Every number is read before the guest's memory is reached, as for every
/// dump; the hypercall counts therefore do not yet include this call.
fn machine_dump(
    vcpu: &Vcpu,
    partition: &Partition,
    tables: Option<NestedTables>,
    sources: Sources<'_>,
    request: Request,
) -> Status {
    let mut dump = MachineDump::zeroed();
    let mut present = MachinePresent::HYPERCALLS | MachinePresent::EXITS;
    if let Some(time) = time() {
        dump.time = time;
        present |= MachinePresent::TIME;
    }
    if let Some(memory) = memory() {
        dump.memory = memory;
        present |= MachinePresent::MEMORY;
    }
    let codes = sources.census.lifetime_codes();
    dump.codes = *codes.dense();
    for (slot, &(code, count)) in dump.sparse.iter_mut().zip(codes.sparse()) {
        *slot = SparseCount {
            code: code.bits(),
            count,
        };
    }
    dump.exits = Exits {
        total: sources.census.lifetime(),
        sparse_entries: codes.sparse().len() as u64,
    };
    dump.hypercalls = Hypercalls {
        answered: core::array::from_fn(|index| ANSWERED[index].load(Ordering::Relaxed)),
    };
    if let Some(nested) = sources.nested {
        let counts = nested.counts();
        let [reflected, answered, unanswered] = counts.outcomes;
        dump.nested = NestedExits {
            total: counts.exits,
            reflected,
            answered,
            unanswered,
        };
        present |= MachinePresent::NESTED;
    }
    let header = dump_header::<MachineDump>(vcpu, present);
    copy_out(
        vcpu,
        partition,
        tables,
        request,
        size_of::<MachineDump>(),
        |buffer| {
            for (flag, offset, bytes) in [
                (
                    MachinePresent::TIME,
                    offset_of!(MachineDump, time),
                    dump.time.wire(),
                ),
                (
                    MachinePresent::EXITS,
                    offset_of!(MachineDump, exits),
                    dump.exits.wire(),
                ),
                (
                    MachinePresent::EXITS,
                    offset_of!(MachineDump, codes),
                    dump.codes.wire(),
                ),
                (
                    MachinePresent::EXITS,
                    offset_of!(MachineDump, sparse),
                    dump.sparse.wire(),
                ),
                (
                    MachinePresent::HYPERCALLS,
                    offset_of!(MachineDump, hypercalls),
                    dump.hypercalls.wire(),
                ),
                (
                    MachinePresent::NESTED,
                    offset_of!(MachineDump, nested),
                    dump.nested.wire(),
                ),
                (
                    MachinePresent::MEMORY,
                    offset_of!(MachineDump, memory),
                    dump.memory.wire(),
                ),
            ] {
                if present.contains(flag) {
                    buffer.section(offset, bytes)?;
                }
            }
            buffer.section(offset_of!(MachineDump, header), header.wire())
        },
    )
}

/// Writes what the TPM of the hypervisor's own is doing into the buffer the
/// caller named.
///
/// Read before the guest's memory is reached, as for every dump. An image
/// without the TPM writes the header alone, naming no section.
fn vtpm_dump(
    vcpu: &Vcpu,
    partition: &Partition,
    tables: Option<NestedTables>,
    request: Request,
) -> Status {
    let mut dump = VtpmDump::zeroed();
    let present = tpm::report(&mut dump);
    let header = dump_header::<VtpmDump>(vcpu, present);
    copy_out(
        vcpu,
        partition,
        tables,
        request,
        size_of::<VtpmDump>(),
        |buffer| {
            for (flag, offset, bytes) in [
                (
                    VtpmPresent::TAKEOVER,
                    offset_of!(VtpmDump, takeover),
                    dump.takeover.wire(),
                ),
                (
                    VtpmPresent::ENCLAVE,
                    offset_of!(VtpmDump, enclave),
                    dump.enclave.wire(),
                ),
                (
                    VtpmPresent::INTERFACE,
                    offset_of!(VtpmDump, interface),
                    dump.interface.wire(),
                ),
                (
                    VtpmPresent::COMMANDS,
                    offset_of!(VtpmDump, commands),
                    dump.commands.wire(),
                ),
                (
                    VtpmPresent::SCHEDULE,
                    offset_of!(VtpmDump, schedule),
                    dump.schedule.wire(),
                ),
            ] {
                if present.contains(flag) {
                    buffer.section(offset, bytes)?;
                }
            }
            buffer.section(offset_of!(VtpmDump, header), header.wire())
        },
    )
}

/// Writes the TPM's NV memory into the buffer the guest named, for a tool to
/// save so the TPM resumes from it after a power cycle.
///
/// The block is read before the guest's memory is reached, as every dump is. It
/// is present only where the TPM was idle to read it unchanging; an image
/// without the TPM, or a TPM busy with a command, writes the header alone, and
/// the tool asks again.
fn vtpm_nv_read(
    vcpu: &Vcpu,
    partition: &Partition,
    tables: Option<NestedTables>,
    request: Request,
) -> Status {
    let mut block = [0u8; hypercall::VTPM_NV_BYTES];
    let present = if tpm::read_nv(&mut block) {
        VtpmNvPresent::BLOCK
    } else {
        VtpmNvPresent::empty()
    };
    let header = dump_header::<VtpmNv>(vcpu, present);
    copy_out(
        vcpu,
        partition,
        tables,
        request,
        size_of::<VtpmNv>(),
        |buffer| {
            if present.contains(VtpmNvPresent::BLOCK) {
                buffer.section(offset_of!(VtpmNv, block), &block)?;
            }
            buffer.section(offset_of!(VtpmNv, header), header.wire())
        },
    )
}

/// Writes the mice the hypervisor speaks for into the buffer the guest named.
///
/// Read before the guest's memory is reached, as for every dump. An image
/// without the layer writes the header alone, naming no section.
fn xhci_enumerate(
    vcpu: &Vcpu,
    partition: &Partition,
    tables: Option<NestedTables>,
    request: Request,
) -> Status {
    let mut list = XhciList::zeroed();
    let present = mice::report(&mut list);
    list.header = dump_header::<XhciList>(vcpu, present);
    copy_out(
        vcpu,
        partition,
        tables,
        request,
        size_of::<XhciList>(),
        |buffer| buffer.dump(&list),
    )
}

/// Writes the numbers of the layer that speaks for the mice into the buffer
/// the guest named.
fn xhci_dump(
    vcpu: &Vcpu,
    partition: &Partition,
    tables: Option<NestedTables>,
    request: Request,
) -> Status {
    let mut dump = XhciDump::zeroed();
    let present = mice::tally(&mut dump);
    dump.header = dump_header::<XhciDump>(vcpu, present);
    copy_out(
        vcpu,
        partition,
        tables,
        request,
        size_of::<XhciDump>(),
        |buffer| buffer.dump(&dump),
    )
}

/// Installs or updates a hardware-breakpoint kernel-function intercept.
fn kprobe_install(
    vcpu: &Vcpu,
    partition: &Partition,
    tables: Option<NestedTables>,
    request: Request,
) -> Status {
    let Some(input) = request.input else {
        return Status::BadArgument;
    };
    copy_out(
        vcpu,
        partition,
        tables,
        request,
        size_of::<KprobeDump>(),
        |buffer| {
            let mut bytes = [0; size_of::<KprobeInstall>()];
            buffer.fetch(input.address, &mut bytes)?;
            let spec = KprobeInstall::from_wire(&bytes);
            ::kprobe::install(&spec).map_err(|error| match error {
                ::kprobe::InstallError::Invalid => Status::BadArgument,
                ::kprobe::InstallError::Full => Status::NotReady,
            })?;
            write_kprobe_dump(vcpu, buffer)
        },
    )
}

/// Removes one hardware-breakpoint kernel-function intercept by address.
fn kprobe_remove(
    vcpu: &Vcpu,
    partition: &Partition,
    tables: Option<NestedTables>,
    request: Request,
) -> Status {
    let Some(input) = request.input else {
        return Status::BadArgument;
    };
    copy_out(
        vcpu,
        partition,
        tables,
        request,
        size_of::<KprobeDump>(),
        |buffer| {
            let mut bytes = [0; size_of::<KprobeRemove>()];
            buffer.fetch(input.address, &mut bytes)?;
            let spec = KprobeRemove::from_wire(&bytes);
            ::kprobe::remove(&spec).map_err(|error| match error {
                ::kprobe::RemoveError::Invalid => Status::BadArgument,
                ::kprobe::RemoveError::NotFound => Status::NotReady,
            })?;
            write_kprobe_dump(vcpu, buffer)
        },
    )
}

/// Clears all installed hardware-breakpoint kernel-function intercepts.
fn kprobe_clear(
    vcpu: &Vcpu,
    partition: &Partition,
    tables: Option<NestedTables>,
    request: Request,
) -> Status {
    copy_out(
        vcpu,
        partition,
        tables,
        request,
        size_of::<KprobeDump>(),
        |buffer| {
            ::kprobe::clear();
            write_kprobe_dump(vcpu, buffer)
        },
    )
}

/// Snapshots all hardware-breakpoint kernel-function intercepts and counters.
fn kprobe_dump(
    vcpu: &Vcpu,
    partition: &Partition,
    tables: Option<NestedTables>,
    request: Request,
) -> Status {
    copy_out(
        vcpu,
        partition,
        tables,
        request,
        size_of::<KprobeDump>(),
        |buffer| write_kprobe_dump(vcpu, buffer),
    )
}

fn write_kprobe_dump(vcpu: &Vcpu, buffer: &Buffer<'_>) -> Result<(), Status> {
    let mut dump = ::kprobe::dump(0, 0, 0, 0);
    dump.header = dump_header::<KprobeDump>(vcpu, dump.header.present);
    buffer.dump(&dump)
}

/// Installs or updates an NPT execute-trap kernel-function detour.
fn detour_install(
    vcpu: &Vcpu,
    partition: &Partition,
    tables: Option<NestedTables>,
    request: Request,
) -> Status {
    if tables.is_some() {
        return Status::Denied;
    }
    let Some(input) = request.input else {
        return Status::BadArgument;
    };
    copy_out(
        vcpu,
        partition,
        tables,
        request,
        size_of::<DetourDump>(),
        |buffer| {
            let mut bytes = [0; size_of::<DetourInstall>()];
            buffer.fetch(input.address, &mut bytes)?;
            let spec = DetourInstall::from_wire(&bytes);
            if !spec.valid() {
                return Err(Status::BadArgument);
            }
            let addressing = Addressing::from_vcpu(vcpu);
            let gpa = partition
                .with_running_memory(tables, addressing, |guest| guest.locate(spec.address))
                .map(|(physical, _)| physical.align_down(chunk::FRAME_SIZE))
                .map_err(|_| Status::Unreachable)?;
            let plan = ::detour::install(&spec, gpa).map_err(|error| match error {
                ::detour::InstallError::Invalid => Status::BadArgument,
                ::detour::InstallError::Full => Status::NotReady,
            })?;
            if let Some(page) = plan.protect_page {
                let Ok(Ok((_, change))) =
                    paging::with(|space| partition.protect_execute(space, page))
                else {
                    ::detour::rollback_install(spec.address);
                    return Err(Status::NotReady);
                };
                if partition.barrier(change).is_err() {
                    return Err(Status::NotReady);
                }
            }
            if let Some(old_page) = plan.release_page
                && let Ok(change) = partition.release_execute(old_page)
            {
                let _ = partition.barrier(change);
            }
            write_detour_dump(vcpu, buffer)
        },
    )
}

/// Removes one NPT execute-trap kernel-function detour by address.
fn detour_remove(
    vcpu: &Vcpu,
    partition: &Partition,
    tables: Option<NestedTables>,
    request: Request,
) -> Status {
    let Some(input) = request.input else {
        return Status::BadArgument;
    };
    copy_out(
        vcpu,
        partition,
        tables,
        request,
        size_of::<DetourDump>(),
        |buffer| {
            let mut bytes = [0; size_of::<DetourRemove>()];
            buffer.fetch(input.address, &mut bytes)?;
            let spec = DetourRemove::from_wire(&bytes);
            let plan = ::detour::remove(&spec).map_err(|error| match error {
                ::detour::RemoveError::Invalid => Status::BadArgument,
                ::detour::RemoveError::NotFound => Status::NotReady,
            })?;
            if let Some(page) = plan.release_page {
                let change = partition
                    .release_execute(page)
                    .map_err(|_| Status::NotReady)?;
                partition.barrier(change).map_err(|_| Status::NotReady)?;
            }
            write_detour_dump(vcpu, buffer)
        },
    )
}

/// Clears all installed NPT execute-trap kernel-function detours.
fn detour_clear(
    vcpu: &Vcpu,
    partition: &Partition,
    tables: Option<NestedTables>,
    request: Request,
) -> Status {
    copy_out(
        vcpu,
        partition,
        tables,
        request,
        size_of::<DetourDump>(),
        |buffer| {
            let plan = ::detour::clear();
            for page in plan.pages() {
                if let Ok(change) = partition.release_execute(page) {
                    let _ = partition.barrier(change);
                }
            }
            write_detour_dump(vcpu, buffer)
        },
    )
}

/// Snapshots all NPT execute-trap kernel-function detours and counters.
fn detour_dump(
    vcpu: &Vcpu,
    partition: &Partition,
    tables: Option<NestedTables>,
    request: Request,
) -> Status {
    copy_out(
        vcpu,
        partition,
        tables,
        request,
        size_of::<DetourDump>(),
        |buffer| write_detour_dump(vcpu, buffer),
    )
}

fn write_detour_dump(vcpu: &Vcpu, buffer: &Buffer<'_>) -> Result<(), Status> {
    let mut dump = ::detour::dump(0, 0, 0, 0);
    dump.header = dump_header::<DetourDump>(vcpu, dump.header.present);
    buffer.dump(&dump)
}

/// Snapshots the hypervisor's in-memory log ring buffer into the caller's
/// [`LogDump`] buffer.
fn log_dump(
    vcpu: &Vcpu,
    partition: &Partition,
    tables: Option<NestedTables>,
    request: Request,
) -> Status {
    let input = request.input;
    copy_out(
        vcpu,
        partition,
        tables,
        request,
        size_of::<LogDump>(),
        |buffer| {
            // A reader streams by naming what it has already consumed; a one-
            // shot reader (or an older one that sends no input) names nothing
            // and is given everything the ring still holds.
            let cursor = match input {
                Some(region) => {
                    let mut bytes = [0u8; size_of::<LogRequest>()];
                    buffer.fetch(region.address, &mut bytes)?;
                    LogRequest::from_wire(&bytes).cursor
                }
                None => 0,
            };
            serial::with_snapshot_since(cursor, |first, second, total_written, lost| {
                let len = (first.len() + second.len()).min(hypercall::LOG_DUMP_BYTES);
                let first_len = first.len().min(len);
                let second_len = (len - first_len).min(second.len());
                #[expect(
                    clippy::cast_possible_truncation,
                    reason = "len is bounded by LOG_DUMP_BYTES (16 MiB), which fits in u32"
                )]
                let len_u32 = len as u32;
                let mut meta = [0u8; 24];
                meta[0..8].copy_from_slice(&total_written.to_le_bytes());
                meta[8..16].copy_from_slice(&lost.to_le_bytes());
                meta[16..20].copy_from_slice(&len_u32.to_le_bytes());
                buffer.section(offset_of!(LogDump, total_written), &meta)?;
                let bytes_off = offset_of!(LogDump, bytes);
                if first_len > 0 {
                    buffer.section(bytes_off, &first[..first_len])?;
                }
                if second_len > 0 {
                    buffer.section(bytes_off + first_len, &second[..second_len])?;
                }
                let header = dump_header::<LogDump>(vcpu, LogPresent::LOG);
                buffer.section(0, header.wire())
            })
        },
    )
}

/// Tells [`ntos`] where the guest's kernel keeps its structures, and writes the
/// level that is followed into the buffer the guest named.
///
/// The layout is checked whole before anything changes, and the answer is
/// written last, as for every command that changes something, so a call that
/// fails while writing it has still taken effect. Whether address spaces are
/// followed is not changed.
fn ntos_initialize(
    vcpu: &Vcpu,
    partition: &Partition,
    tables: Option<NestedTables>,
    request: Request,
) -> Status {
    // Decoding gives a command that takes input one; a request without it is
    // a disagreement inside this hypervisor, answered as the caller's mistake.
    let Some(input) = request.input else {
        return Status::BadArgument;
    };
    copy_out(
        vcpu,
        partition,
        tables,
        request,
        size_of::<NtosTracking>(),
        |buffer| {
            let mut bytes = [0; size_of::<NtosLayout>()];
            buffer.fetch(input.address, &mut bytes)?;
            ntos::initialize(NtosLayout::from_wire(&bytes)).map_err(|_| Status::BadArgument)?;
            tracking(vcpu, buffer)
        },
    )
}

/// Starts following the address spaces the caller loads, and writes the level
/// that is followed into the buffer the guest named.
///
/// The kernel is the caller: the guest's own where the caller is the guest, and
/// the guest's guest where it is that. The next entry of every processor
/// intercepts the writes of `CR3` at that level, and none at the other.
fn ntos_track(
    vcpu: &Vcpu,
    partition: &Partition,
    tables: Option<NestedTables>,
    sources: Sources<'_>,
    request: Request,
) -> Status {
    let level = if sources
        .nested
        .is_some_and(|nested| nested.inner().is_some())
    {
        NtosLevel::Inner
    } else {
        NtosLevel::Guest
    };
    copy_out(
        vcpu,
        partition,
        tables,
        request,
        size_of::<NtosTracking>(),
        |buffer| {
            ntos::track(level).map_err(|_| Status::NotReady)?;
            tracking(vcpu, buffer)
        },
    )
}

/// Stops following address spaces, and writes the level that is followed —
/// none — into the buffer the guest named.
///
/// The next entry of every processor stops intercepting the writes of `CR3`
/// that were; one that is in the guest now finishes its run with them
/// intercepted, and they are performed and not looked at.
fn ntos_untrack(
    vcpu: &Vcpu,
    partition: &Partition,
    tables: Option<NestedTables>,
    request: Request,
) -> Status {
    copy_out(
        vcpu,
        partition,
        tables,
        request,
        size_of::<NtosTracking>(),
        |buffer| {
            ntos::untrack();
            tracking(vcpu, buffer)
        },
    )
}

/// Writes the level that is followed into the buffer, as the answer to a call
/// that changes what is.
///
/// # Errors
///
/// As [`Buffer::section`].
fn tracking(vcpu: &Vcpu, buffer: &Buffer<'_>) -> Result<(), Status> {
    let mut result = NtosTracking::zeroed();
    result.level = ntos::target().map_or(0, NtosLevel::word);
    result.header = dump_header::<NtosTracking>(vcpu, NtosPresent::STATE);
    buffer.dump(&result)
}

/// How many processes are copied out of the table at a time, so that the dump
/// is written without being built.
const PROCESS_CHUNK: usize = 16;

/// Writes what [`ntos`] has learned of the guest's kernel into the buffer the
/// guest named.
///
/// The processes go in a few at a time, straight into the buffer, because the
/// whole of them is more than this stack should hold; the state, which says how
/// many were written, goes after them, and the header last.
fn ntos_dump(
    vcpu: &Vcpu,
    partition: &Partition,
    tables: Option<NestedTables>,
    request: Request,
) -> Status {
    let header = dump_header::<NtosDump>(vcpu, NtosPresent::all());
    copy_out(
        vcpu,
        partition,
        tables,
        request,
        size_of::<NtosDump>(),
        |buffer| {
            let mut chunk = [NtosProcess::zeroed(); PROCESS_CHUNK];
            let mut listed = 0;
            while listed < MAX_PROCESSES {
                let copied = ntos::processes(listed, &mut chunk).min(MAX_PROCESSES - listed);
                if copied == 0 {
                    break;
                }
                let at = offset_of!(NtosDump, processes) + listed * size_of::<NtosProcess>();
                buffer.section(at, &chunk.wire()[..copied * size_of::<NtosProcess>()])?;
                listed += copied;
            }
            let mut state = ntos::state();
            state.listed = u64::try_from(listed).unwrap_or(u64::MAX);
            buffer.section(offset_of!(NtosDump, state), state.wire())?;
            buffer.section(offset_of!(NtosDump, header), header.wire())
        },
    )
}

/// How many events are read out of the guest's block at a time, so that no
/// allocation stands between a batch and the mice.
const EVENT_CHUNK: usize = 16;

/// Injects the events of the block the guest named, and writes what became of
/// each into the buffer it named.
///
/// The block is checked whole before an event is applied: a count the block
/// cannot hold, or a flag word that is not zero, is refused with nothing done.
/// Past that an event that cannot be applied does not stop the ones after it;
/// its own status says why. The answer is written last, so a call that fails
/// while writing it has still applied the events it read.
fn xhci_inject(
    vcpu: &Vcpu,
    partition: &Partition,
    tables: Option<NestedTables>,
    request: Request,
) -> Status {
    // Decoding gives a command that takes input one; a request without it is
    // a disagreement inside this hypervisor, answered as the caller's mistake.
    let Some(input) = request.input else {
        return Status::BadArgument;
    };
    let mut result = InjectResult::zeroed();
    copy_out(
        vcpu,
        partition,
        tables,
        request,
        size_of::<InjectResult>(),
        |buffer| {
            let mut header = [0; InjectBlock::HEADER_BYTES];
            buffer.fetch(input.address, &mut header)?;
            let [count, flags] = [0, 4].map(|at| {
                u32::from_ne_bytes([header[at], header[at + 1], header[at + 2], header[at + 3]])
            });
            let events = usize::try_from(count).unwrap_or(usize::MAX);
            let wanted = events
                .checked_mul(size_of::<InjectEvent>())
                .and_then(|bytes| bytes.checked_add(InjectBlock::HEADER_BYTES))
                .and_then(|bytes| u64::try_from(bytes).ok());
            if flags != 0
                || events > MAX_EVENTS
                || wanted.is_none_or(|wanted| wanted > input.length)
            {
                return Err(Status::BadArgument);
            }
            let mut queued = 0_u32;
            let mut chunk = [0; EVENT_CHUNK * size_of::<InjectEvent>()];
            let mut first = 0;
            while first < events {
                let take = (events - first).min(EVENT_CHUNK);
                let bytes = &mut chunk[..take * size_of::<InjectEvent>()];
                let at = input.address.wrapping_add(
                    (InjectBlock::HEADER_BYTES + first * size_of::<InjectEvent>()) as u64,
                );
                buffer.fetch(at, bytes)?;
                let read = bytes.as_chunks::<{ size_of::<InjectEvent>() }>().0;
                for (index, event) in read.iter().enumerate() {
                    let (status, taken) = mice::inject(&InjectEvent::from_wire(event));
                    queued = queued.saturating_add(taken);
                    result.statuses[first + index] = status.byte();
                }
                first += take;
            }
            result.count = count;
            result.queued = queued;
            result.header = dump_header::<InjectResult>(vcpu, mice::PRESENT);
            buffer.dump(&result)
        },
    )
}

/// How much of the physical memory reserved for the hypervisor is in use, or
/// `None` before that memory is the machine's rather than one function's.
///
/// The lock the address space lives behind is taken and released here, before
/// the guest's own memory is reached at all — as every number this dump carries
/// is read — because the walk of the caller's buffer takes it too and would
/// wait for itself.
fn memory() -> Option<Memory> {
    paging::with(|space| {
        let frames = space.frames();
        Memory {
            reserved_bytes: chunk::CHUNK_SIZE,
            metadata_bytes: chunk::METADATA_SIZE,
            allocated_bytes: frames.allocated_bytes(),
            free_bytes: frames.free_bytes(),
        }
    })
    .ok()
}

/// How long the hypervisor has been running and by what clock, or `None`
/// before a clock is installed.
fn time() -> Option<Time> {
    let source = clock::source()?;
    let uptime = clock::now()?;
    let wall = clock::wall_clock();
    let mut flags = TimeFlags::empty();
    flags.set(TimeFlags::WALL, wall.is_some());
    Some(Time {
        flags,
        uptime_nanos: uptime.nanos(),
        wall_nanos: wall.map_or(0, clock::Wall::nanos),
        timestamp: processor::timestamp(),
        frequency: source.frequency().hz(),
        source: match source.kind() {
            clock::Kind::Tsc => ClockSource::Tsc,
            clock::Kind::Hpet => ClockSource::Hpet,
            clock::Kind::PmTimer => ClockSource::PmTimer,
        }
        .word(),
        bits: source.bits(),
    })
}

/// The header of a dump `D` naming the sections in `present`, for the
/// processor this runs on and a caller at the privilege level `vcpu` was at.
///
/// The processor is found by the identifier its own controller answers to,
/// looked up in the roster firmware published; whatever of that cannot be read
/// is [`UNKNOWN`] rather than a processor it is not.
fn dump_header<D: Dump>(vcpu: &Vcpu, present: D::Present) -> DumpHeader<D::Present> {
    let apic_id = apic::local().ok().map(LocalApic::id);
    let roster = cpu::roster().ok();
    let cpu_index = apic_id
        .zip(roster)
        .and_then(|(apic_id, roster)| roster.find(apic_id))
        .map_or(UNKNOWN, |entry| count(entry.index().get()));
    DumpHeader::new::<D>(
        present,
        cpu_index,
        apic_id.map_or(UNKNOWN, cpu::ApicId::get),
        u32::from(vcpu.save().cpl),
        roster.map_or(UNKNOWN, |roster| count(roster.count())),
    )
}

/// A vector as a dump carries one, which is [`ABSENT`] where there is none.
fn vector(vector: Option<Vector>) -> u32 {
    vector.map_or(ABSENT, |vector| u32::from(vector.number()))
}

/// An address as a dump carries one, which is zero where there is none — no
/// structure of this hypervisor's is ever at physical zero.
fn address(address: Option<x86_64::PhysAddr>) -> u64 {
    address.map_or(0, x86_64::PhysAddr::as_u64)
}

/// A count as a dump carries one.
///
/// Every count here is bounded by an array this hypervisor sized, so the
/// saturation is unreachable rather than a truncation a reader could be handed.
fn count(count: usize) -> u32 {
    u32::try_from(count).unwrap_or(u32::MAX)
}

/// The face the controller is in, as the interface names it.
fn face(face: Face) -> Mode {
    match face {
        Face::Disabled => Mode::Disabled,
        Face::XApic => Mode::XApic,
        Face::X2Apic => Mode::X2Apic,
    }
}

/// How the timer counts, as the interface names it — including the encoding the
/// architecture reserves, which a guest can write and a dump has to be able to
/// report.
fn timing(timing: Option<Timing>) -> TimerMode {
    match timing {
        Some(Timing::OneShot) => TimerMode::OneShot,
        Some(Timing::Periodic) => TimerMode::Periodic,
        Some(Timing::Deadline) => TimerMode::Deadline,
        None => TimerMode::Reserved,
    }
}

/// Where the processor is in the sequence that starts it, as the interface
/// names it.
fn startup(startup: StartupPhase) -> Startup {
    match startup {
        StartupPhase::Running => Startup::Running,
        StartupPhase::InitRequested => Startup::InitRequested,
        StartupPhase::WaitingForSipi => Startup::WaitingForSipi,
    }
}

/// The controller's condition, as the interface's own flag word.
///
/// A table rather than a cast, because the two sets are different vocabularies
/// that happen to agree today: the interface is versioned and the controller's
/// crate is not, so a bit that moves on either side has to be a line here
/// rather than a silent change of meaning.
fn flags(state: State) -> EmulatedFlags {
    let mut flags = EmulatedFlags::empty();
    for (held, flag) in [
        (State::BOOTSTRAP, EmulatedFlags::BOOTSTRAP),
        (State::STARTABLE, EmulatedFlags::STARTABLE),
        (State::SOFTWARE_ENABLED, EmulatedFlags::SOFTWARE_ENABLED),
        (State::ACCEPTING, EmulatedFlags::ACCEPTING),
        (State::RUNNING, EmulatedFlags::RUNNING),
        (State::AWAY, EmulatedFlags::AWAY),
        (State::OWNED, EmulatedFlags::OWNED),
        (State::DEADLINE_OFFERED, EmulatedFlags::DEADLINE_OFFERED),
        (State::X2APIC_OFFERED, EmulatedFlags::X2APIC_OFFERED),
    ] {
        flags.set(flag, state.contains(held));
    }
    flags
}

/// The banks and the entry table the interface carries are the ones this
/// hypervisor's own controllers have. They are separate statements — the
/// interface has no dependency on the rest of pulzar and must not grow one — so
/// a disagreement is caught here rather than by a reader finding a bank half
/// reported.
const _: () = assert!(
    BANK_SLOTS == apic::VECTOR_WORDS
        && LVT_ENTRIES == apic::LVT_ENTRIES
        && SOURCES == Source::ALL.len(),
    "the interface and this hypervisor's controllers disagree about a bank, the entry table or the \
     sources",
);

/// The same for the counts of a guest's guests' exits by code: the interface
/// carries one per code with an intercept bit, which is what the census counts.
const _: () = assert!(
    NESTED_CODES == INTERCEPTED_CODES,
    "the interface and the census disagree about how many exit codes are counted one by one",
);

/// And for the calling processor's exits by code: the interface carries every
/// code the census counts one by one, and as many of the rest as it keeps.
const _: () = assert!(
    MACHINE_CODES == DENSE && SPARSE_CODES == SPARSE,
    "the interface and the census disagree about how exit codes are counted",
);
