//! The call a guest makes into the pulzar hypervisor, and what comes back.
//!
//! One instruction, `VMMCALL`, which the hypervisor intercepts. The
//! architecture puts no privilege restriction on it at all: a guest executes it
//! at any privilege level, and the exit reaches the host the same way from ring
//! zero and from ring three. So a debugging tool inside the guest needs no
//! driver — it issues the call itself, from an ordinary process, and this crate
//! is the whole of what both sides have to agree on.
//!
//! # The registers
//!
//! - `RAX` carries the command: a selector naming this interface, the version
//!   of it the caller was built against, and which command is being made. All
//!   three in one register, because the first thing the host has to decide
//!   about an intercepted `VMMCALL` is whether it belongs to this interface at
//!   all — the instruction has other users inside the same guest, and a word
//!   that happens to be in `RAX` must not be read as a hypercall.
//! - `RDI` carries the address of the buffer the answer is written to, as the
//!   caller's own linear address: the address a process has for its own memory,
//!   which the host translates through the guest's page tables. A guest cannot
//!   learn where its memory is in physical terms without asking its operating
//!   system, and the point of this interface is that it need not ask anything.
//! - `RSI` carries how many bytes of that buffer the host may write.
//! - `RDX` and `R8` carry the address and the length of an input block, for the
//!   commands that take one, and are zero for every other command.
//! - `R9` is zero for every command that is not one of the [memory
//!   commands](MemoryRequest), which use all five argument registers for
//!   themselves and answer in `RDX` and `RCX` as well.
//! - `RAX` carries the [`Status`] back.
//!
//! Nothing else is read and nothing else is written. Every other register the
//! guest had is the guest's, and the flags are left as the instruction leaves
//! them.
//!
//! # Versioning
//!
//! [`VERSION`] travels in every command word, and a host that does not
//! implement it refuses the call with [`Status::Version`] rather than writing a
//! structure the caller would read at the wrong offsets. The buffer the host
//! writes then repeats the version in its own header, so a reader that kept a
//! dump can still tell what it is holding.
//!
//! # What this crate is not
//!
//! It has no dependency on any other part of pulzar, and it must not grow one.
//! Both ends need it: the hypervisor's exit path, which is `no_std` firmware
//! code, and a tool inside the guest, which is an ordinary hosted program. A
//! crate that reached into the hypervisor would drag the whole of it into the
//! tool.

#![no_std]

mod apic;
mod detour;
mod dump;
mod issue;
mod kprobe;
mod log_dump;
mod machine;
mod memory;
mod nested;
mod ntos;
mod vtpm;
mod xhci;

use core::{
    fmt::{self, Display, Formatter},
    slice,
};

#[cfg(not(feature = "no-crash"))]
pub use crate::issue::hang;
pub use crate::{
    apic::{
        ABSENT, ApicDump, Avic, AvicFlags, BANK_SLOTS, DebtKind, Emulated, EmulatedFlags, Header,
        LOGICAL_ENTRIES, LVT_ENTRIES, Mismatch, Mode, PAGE_BYTES, PHYSICAL_ENTRIES, Present, Real,
        RealFlags, SOURCES, SourceState, Startup, TimerMode,
    },
    detour::{
        DETOUR_SLOTS, DetourDump, DetourInstall, DetourKind, DetourPresent, DetourRemove,
        DetourSlot,
    },
    dump::{Dump, DumpHeader, UNKNOWN},
    issue::{
        Answer, apic_dump, detour_clear, detour_dump, detour_install, detour_remove, issue,
        kprobe_clear, kprobe_dump, kprobe_install, kprobe_remove, log_dump, machine_dump,
        nested_dump, ntos_dump, ntos_initialize, ntos_track, ntos_untrack, stop, vtpm_dump,
        vtpm_nv_read, xhci_dump, xhci_enumerate, xhci_inject,
    },
    kprobe::{
        KPROBE_SLOTS, KprobeDump, KprobeInstall, KprobeKind, KprobePresent, KprobeRemove,
        KprobeSlot,
    },
    log_dump::{LOG_DUMP_BYTES, LogDump, LogPresent, LogRequest},
    machine::{
        ClockSource, Exits, Hypercalls, MACHINE_CODES, MachineDump, MachinePresent, Memory,
        NestedExits, SPARSE_CODES, SparseCount, Time, TimeFlags,
    },
    memory::{
        MAX_TRANSFER, MemoryRequest, MemorySpace, Moved, Reply, Translated, read_gpa, read_gva,
        translate_gva, write_gpa, write_gva,
    },
    nested::{
        GuestFlags, NESTED_CODES, NestedBlock, NestedCounts, NestedDump, NestedFormat, NestedGuest,
        NestedPresent, NestedSlot, SlotFlags,
    },
    ntos::{
        ADDRESS_SPACES, LayoutError, MAX_PROCESSES, NTOS_OUTCOMES, NTOS_SOURCES, NtosDump,
        NtosLayout, NtosLevel, NtosOutcome, NtosPresent, NtosProcess, NtosSource, NtosState,
        NtosTracking, OFFSET_LIMIT,
    },
    vtpm::{
        ERROR_BYTES, EnclaveFlags, Generation, InterfaceFlags, Outcome, SLICE_ENDINGS, SLICE_KINDS,
        Stage, VtpmCommands, VtpmDump, VtpmEnclave, VtpmInterface, VtpmNv, VtpmNvPresent,
        VtpmPresent, VtpmSchedule, VtpmTakeover,
    },
    xhci::{
        AXES, AxisExtent, CONTROLLER_COUNTERS, COUNTER_NAMES, ControllerDump, ControllerPhase,
        ControllerRecord, DeviceFlags, DeviceRecord, EndpointRecord, EventFlags, Fraction,
        Handling, HidProtocol, INJECT_STATUSES, InjectBlock, InjectEvent, InjectResult,
        InjectStatus, InterfaceRecord, JOURNAL_ENTRIES, JournalEntry, JournalKind, ListFlags,
        MAX_CONTROLLERS, MAX_DEVICES, MAX_ENDPOINTS, MAX_EVENTS, MAX_INTERFACES, MAX_TARGETS,
        MouseFlags, MouseRecord, REASON_BYTES, Signalling, Takeover, TakeoverStage, UNKNOWN_STATE,
        XhciDump, XhciList, XhciPresent,
    },
};

/// Names this interface in the command register.
///
/// A recognizable byte string rather than a small integer, for the reason the
/// portal's own notifications are: `VMMCALL` has other users inside the same
/// guest, and a command word that could be arrived at by accident is one whose
/// arrival would be answered as a hypercall.
pub const SELECTOR: u32 = u32::from_be_bytes(*b"PULZ");

/// The version of this interface both sides must agree on.
///
/// Bump it whenever a structure below changes meaning, moves a field, or grows
/// one: the tool and the hypervisor are built together but need not be *run*
/// together, and a mismatched pair must be refused at the call rather than
/// misread afterwards.
pub const VERSION: u16 = 17;

/// How the command word is divided.
const CODE_BITS: u32 = u16::BITS;

/// Where the version sits in it.
const VERSION_SHIFT: u32 = CODE_BITS;

/// Where the selector sits in it.
const SELECTOR_SHIFT: u32 = u32::BITS;

/// The alignment every copy-out buffer must have.
///
/// Every structure in this ABI is a `#[repr(C)]` layout of quadwords and
/// doublewords, so a buffer that is not quadword aligned is one whose fields a
/// reader could not name without an unaligned access. Refusing it is also the
/// cheapest sanity check there is on an address the host is about to be pointed
/// at.
pub const ALIGNMENT: u64 = 8;

/// How many bytes the TPM's NV memory is, which a [`VtpmNv`] carries whole.
///
/// The reference implementation's `NV_MEMORY_SIZE`. The `vtpm` crate holds its
/// own NV memory to exactly this, so the two sides of [`Command::VTPM_NV_READ`]
/// agree without either depending on the other.
pub const VTPM_NV_BYTES: usize = 16384;

/// Which command a guest is making.
///
/// A newtype over the whole command word rather than an enum, because the word
/// carries three things and only one of them is the command: the code names the
/// operation, and the selector and version around it are what make a word from
/// another user of the instruction impossible to mistake for one of these.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Command(u16);

impl Command {
    /// Everything the calling processor's interrupt controllers hold, written
    /// into the caller's buffer.
    ///
    /// The emulated controller the guest sees, the machine's own controller
    /// underneath it, and the structures the hardware delivers through where
    /// the processor is driving that controller itself.
    pub const APIC_DUMP: Self = Self(1);

    /// What the calling processor holds for its guest's own guests, written
    /// into the caller's buffer.
    ///
    /// The guest's state as a hypervisor, and — where the caller is one of
    /// those guests — the slot it runs in, the block and the nested tables the
    /// processor runs it with, and what has been counted of its exits.
    pub const NESTED_DUMP: Self = Self(2);

    /// The machine's own numbers, written into the caller's buffer.
    ///
    /// How long the hypervisor has been running and by what clock, the calling
    /// processor's exits by code, the machine's hypercalls by how each was
    /// answered, and the exits of the guest's own guests on the calling
    /// processor.
    pub const MACHINE_DUMP: Self = Self(3);

    /// The TPM of the hypervisor's own, written into the caller's buffer.
    ///
    /// What became of taking the machine's TPM over, the TPM's own guest, the
    /// interface the guest drives it through, what the guest's commands came
    /// to, and how the TPM was given time.
    pub const VTPM_DUMP: Self = Self(4);

    /// The USB mice the hypervisor speaks for, written into the caller's
    /// buffer.
    ///
    /// Each mouse's name, where its reports come from, and what its reports
    /// can say: its buttons, its axes' extents and its wheels' multipliers.
    pub const XHCI_ENUMERATE: Self = Self(5);

    /// Movement and button changes to inject into those mice, read from the
    /// caller's input block; what became of each is written into the caller's
    /// buffer.
    pub const XHCI_INJECT: Self = Self(6);

    /// The numbers of the layer that speaks for the mice, written into the
    /// caller's buffer.
    pub const XHCI_DUMP: Self = Self(7);

    /// The offsets of a Windows kernel's structures, read from the caller's
    /// input block; the level followed once the call is served is written into
    /// the caller's buffer.
    ///
    /// It only says where to look, and starts nothing: the address spaces the
    /// kernel loads are followed from [`Command::NTOS_TRACK`] on. Calling it
    /// again starts over, with the table emptied.
    pub const NTOS_INITIALIZE: Self = Self(8);

    /// What the hypervisor has learned of the guest's Windows kernel, written
    /// into the caller's buffer.
    ///
    /// How tracking is set up and what it has seen, and the processes whose
    /// address spaces were loaded.
    pub const NTOS_DUMP: Self = Self(9);

    /// Reads physical memory into the caller's buffer.
    ///
    /// A [memory command](MemoryRequest): the address is physical in the
    /// [`MemorySpace`] named.
    pub const READ_GPA: Self = Self(10);

    /// Writes the caller's buffer into physical memory.
    pub const WRITE_GPA: Self = Self(11);

    /// Reads the memory a linear address is mapped to into the caller's buffer.
    pub const READ_GVA: Self = Self(12);

    /// Writes the caller's buffer to the memory a linear address is mapped to.
    pub const WRITE_GVA: Self = Self(13);

    /// Finds the physical address a linear address is mapped to, and answers
    /// with it.
    pub const TRANSLATE_GVA: Self = Self(14);

    /// Starts following the address spaces the calling guest loads, by the
    /// layout [`Command::NTOS_INITIALIZE`] gave; the level followed is written
    /// into the caller's buffer.
    ///
    /// The calling guest is the kernel: see [`NtosLevel`]. Until this, and
    /// again after [`Command::NTOS_UNTRACK`], the hypervisor intercepts none of
    /// the guest's writes of `CR3`.
    pub const NTOS_TRACK: Self = Self(15);

    /// Stops following address spaces, and stops intercepting the writes of
    /// `CR3` that were followed. What was learned is kept.
    pub const NTOS_UNTRACK: Self = Self(16);

    /// Stops the whole machine as a failure would: every processor frozen
    /// where it is, and the report drawn on whatever screen the hypervisor
    /// can take over. Nothing comes back from it.
    ///
    /// For seeing that a stop works and that its report can be read off the
    /// screen, before one is needed. Only in an image built to trust its
    /// guest with the machine; any other refuses it with [`Status::Denied`],
    /// since the instruction has no privilege restriction and any process
    /// could otherwise stop the machine. An image built without the report
    /// refuses it the same way. No buffer: the buffer arguments are zero.
    pub const STOP: Self = Self(17);

    /// Spins the calling processor in the host with CLI, until its parent's
    /// watchdog captures it. Only trusted-guest images with crash reporting
    /// and a calibrated watchdog accept this destructive test.
    #[cfg(not(feature = "no-crash"))]
    pub const HANG: Self = Self(18);

    /// Installs or updates a hardware-breakpoint kernel-function intercept from
    /// [`KprobeInstall`], writing the resulting [`KprobeDump`] into the
    /// caller's buffer.
    pub const KPROBE_INSTALL: Self = Self(19);

    /// Removes every installed kernel-function intercept and writes the cleared
    /// [`KprobeDump`] into the caller's buffer.
    pub const KPROBE_CLEAR: Self = Self(20);

    /// Snapshots all kernel-function intercept slots and counters into the
    /// caller's [`KprobeDump`] buffer.
    pub const KPROBE_DUMP: Self = Self(21);

    /// Snapshots the hypervisor's in-memory log ring buffer into the caller's
    /// [`LogDump`] buffer.
    pub const LOG_DUMP: Self = Self(22);

    /// Reads the TPM's NV memory out into the caller's [`VtpmNv`] buffer, for a
    /// tool to save so the TPM resumes from it after a power cycle.
    pub const VTPM_NV_READ: Self = Self(23);

    /// Removes one installed hardware-breakpoint kernel-function intercept by
    /// address from [`KprobeRemove`] and writes the updated [`KprobeDump`] into
    /// the caller's buffer.
    pub const KPROBE_REMOVE: Self = Self(24);

    /// Installs or updates an NPT execute-trap kernel-function detour from
    /// [`DetourInstall`] and writes the resulting [`DetourDump`] into the
    /// caller's buffer.
    pub const DETOUR_INSTALL: Self = Self(25);

    /// Removes one installed NPT execute-trap kernel-function detour by address
    /// from [`DetourRemove`] and writes the updated [`DetourDump`] into the
    /// caller's buffer.
    pub const DETOUR_REMOVE: Self = Self(26);

    /// Removes every installed NPT execute-trap detour and writes the cleared
    /// [`DetourDump`] into the caller's buffer.
    pub const DETOUR_CLEAR: Self = Self(27);

    /// Snapshots all NPT execute-trap detour slots and counters into the
    /// caller's [`DetourDump`] buffer.
    pub const DETOUR_DUMP: Self = Self(28);

    /// The command a code names, or `None` for one this interface does not
    /// define.
    #[must_use]
    pub const fn from_code(code: u16) -> Option<Self> {
        match code {
            code if code == Self::APIC_DUMP.0 => Some(Self::APIC_DUMP),
            code if code == Self::NESTED_DUMP.0 => Some(Self::NESTED_DUMP),
            code if code == Self::MACHINE_DUMP.0 => Some(Self::MACHINE_DUMP),
            code if code == Self::VTPM_DUMP.0 => Some(Self::VTPM_DUMP),
            code if code == Self::XHCI_ENUMERATE.0 => Some(Self::XHCI_ENUMERATE),
            code if code == Self::XHCI_INJECT.0 => Some(Self::XHCI_INJECT),
            code if code == Self::XHCI_DUMP.0 => Some(Self::XHCI_DUMP),
            code if code == Self::NTOS_INITIALIZE.0 => Some(Self::NTOS_INITIALIZE),
            code if code == Self::NTOS_DUMP.0 => Some(Self::NTOS_DUMP),
            code if code == Self::READ_GPA.0 => Some(Self::READ_GPA),
            code if code == Self::WRITE_GPA.0 => Some(Self::WRITE_GPA),
            code if code == Self::READ_GVA.0 => Some(Self::READ_GVA),
            code if code == Self::WRITE_GVA.0 => Some(Self::WRITE_GVA),
            code if code == Self::TRANSLATE_GVA.0 => Some(Self::TRANSLATE_GVA),
            code if code == Self::NTOS_TRACK.0 => Some(Self::NTOS_TRACK),
            code if code == Self::NTOS_UNTRACK.0 => Some(Self::NTOS_UNTRACK),
            code if code == Self::STOP.0 => Some(Self::STOP),
            #[cfg(not(feature = "no-crash"))]
            code if code == Self::HANG.0 => Some(Self::HANG),
            code if code == Self::KPROBE_INSTALL.0 => Some(Self::KPROBE_INSTALL),
            code if code == Self::KPROBE_CLEAR.0 => Some(Self::KPROBE_CLEAR),
            code if code == Self::KPROBE_DUMP.0 => Some(Self::KPROBE_DUMP),
            code if code == Self::LOG_DUMP.0 => Some(Self::LOG_DUMP),
            code if code == Self::VTPM_NV_READ.0 => Some(Self::VTPM_NV_READ),
            code if code == Self::KPROBE_REMOVE.0 => Some(Self::KPROBE_REMOVE),
            code if code == Self::DETOUR_INSTALL.0 => Some(Self::DETOUR_INSTALL),
            code if code == Self::DETOUR_REMOVE.0 => Some(Self::DETOUR_REMOVE),
            code if code == Self::DETOUR_CLEAR.0 => Some(Self::DETOUR_CLEAR),
            code if code == Self::DETOUR_DUMP.0 => Some(Self::DETOUR_DUMP),
            _ => None,
        }
    }

    /// Whether this command travels in registers alone, with no buffer.
    #[must_use]
    pub const fn in_registers(self) -> bool {
        matches!(
            self,
            Self::READ_GPA
                | Self::WRITE_GPA
                | Self::READ_GVA
                | Self::WRITE_GVA
                | Self::TRANSLATE_GVA
        )
    }

    /// Whether this command is made on a linear address.
    #[must_use]
    pub const fn linear(self) -> bool {
        matches!(self, Self::READ_GVA | Self::WRITE_GVA | Self::TRANSLATE_GVA)
    }

    /// Whether this command reads an input block.
    #[must_use]
    pub const fn takes_input(self) -> bool {
        matches!(
            self,
            Self::XHCI_INJECT
                | Self::NTOS_INITIALIZE
                | Self::KPROBE_INSTALL
                | Self::KPROBE_REMOVE
                | Self::DETOUR_INSTALL
                | Self::DETOUR_REMOVE
                | Self::LOG_DUMP
        )
    }

    /// How many bytes of input block this command needs before it will be
    /// served: none for a command that takes no input.
    #[must_use]
    pub const fn input_bytes(self) -> u64 {
        match self {
            Self::XHCI_INJECT => InjectBlock::HEADER_BYTES as u64,
            Self::NTOS_INITIALIZE => size_of::<NtosLayout>() as u64,
            Self::KPROBE_INSTALL => size_of::<KprobeInstall>() as u64,
            Self::KPROBE_REMOVE => size_of::<KprobeRemove>() as u64,
            Self::DETOUR_INSTALL => size_of::<DetourInstall>() as u64,
            Self::DETOUR_REMOVE => size_of::<DetourRemove>() as u64,
            Self::LOG_DUMP => size_of::<LogRequest>() as u64,
            _ => 0,
        }
    }

    /// The word this command travels in the command register as.
    #[must_use]
    pub const fn word(self) -> u64 {
        ((SELECTOR as u64) << SELECTOR_SHIFT) | ((VERSION as u64) << VERSION_SHIFT) | self.0 as u64
    }

    /// The code that names this command.
    #[must_use]
    pub const fn code(self) -> u16 {
        self.0
    }

    /// How many bytes of buffer this command needs before it will be served.
    #[must_use]
    pub const fn bytes(self) -> u64 {
        match self {
            #[cfg(not(feature = "no-crash"))]
            Self::HANG => 0,
            Self::XHCI_ENUMERATE => size_of::<XhciList>() as u64,
            Self::XHCI_INJECT => size_of::<InjectResult>() as u64,
            Self::XHCI_DUMP => size_of::<XhciDump>() as u64,
            Self::APIC_DUMP => size_of::<ApicDump>() as u64,
            Self::NESTED_DUMP => size_of::<NestedDump>() as u64,
            Self::MACHINE_DUMP => size_of::<MachineDump>() as u64,
            Self::VTPM_DUMP => size_of::<VtpmDump>() as u64,
            Self::VTPM_NV_READ => size_of::<VtpmNv>() as u64,
            Self::NTOS_INITIALIZE | Self::NTOS_TRACK | Self::NTOS_UNTRACK => {
                size_of::<NtosTracking>() as u64
            }
            Self::NTOS_DUMP => size_of::<NtosDump>() as u64,
            Self::KPROBE_INSTALL | Self::KPROBE_REMOVE | Self::KPROBE_CLEAR | Self::KPROBE_DUMP => {
                size_of::<KprobeDump>() as u64
            }
            Self::DETOUR_INSTALL | Self::DETOUR_REMOVE | Self::DETOUR_CLEAR | Self::DETOUR_DUMP => {
                size_of::<DetourDump>() as u64
            }
            Self::LOG_DUMP => size_of::<LogDump>() as u64,
            Self::READ_GPA
            | Self::WRITE_GPA
            | Self::READ_GVA
            | Self::WRITE_GVA
            | Self::TRANSLATE_GVA
            | Self::STOP => 0,
            // Every command this interface defines is answered above; a value
            // that reached here would be one `from_code` had accepted and this
            // had not, which is a mistake in this crate rather than in a caller.
            _ => u64::MAX,
        }
    }
}

/// The argument words a command carries.
///
/// The first two describe the buffer the answer goes in, for every command
/// this interface has but the memory commands: where it is, and how much of it
/// the host may write. The next two describe the input block of a command that
/// takes one, and are zero for every other. The last is for the memory
/// commands alone. They are carried together so that the register convention
/// is stated in one place and the issuer cannot put them in the wrong order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Arguments {
    /// The word in `RDI`.
    pub first: u64,
    /// The word in `RSI`.
    pub second: u64,
    /// The word in `RDX`.
    pub third: u64,
    /// The word in `R8`.
    pub fourth: u64,
    /// The word in `R9`.
    pub fifth: u64,
}

impl Arguments {
    /// The arguments naming a copy-out buffer at `address`, of `capacity`
    /// bytes, and no input.
    #[must_use]
    pub const fn buffer(address: u64, capacity: u64) -> Self {
        Self {
            first: address,
            second: capacity,
            third: 0,
            fourth: 0,
            fifth: 0,
        }
    }

    /// The arguments naming a copy-out buffer as [`Arguments::buffer`] does,
    /// and an input block at `input` of `length` bytes.
    #[must_use]
    pub const fn with_input(address: u64, capacity: u64, input: u64, length: u64) -> Self {
        Self {
            first: address,
            second: capacity,
            third: input,
            fourth: length,
            fifth: 0,
        }
    }

    /// The arguments of a memory command: the address to act on, the caller's
    /// buffer, how many bytes, the space the address is in and the page tables
    /// a linear one is walked through.
    #[must_use]
    pub const fn memory(
        target: u64,
        buffer: u64,
        length: u64,
        space: MemorySpace,
        root: u64,
    ) -> Self {
        Self {
            first: target,
            second: buffer,
            third: length,
            fourth: space.word(),
            fifth: root,
        }
    }
}

/// What an intercepted `VMMCALL` turns out to be.
///
/// Three outcomes, and the first is why this is not a `Result`: an instruction
/// this interface has nothing to do with is not a failed hypercall, and a host
/// that answered one as if it were would be stealing an instruction from
/// whatever else in the guest issues it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decoded {
    /// Not this interface's. The command register carries no selector, so
    /// whatever the instruction was for, it was not this.
    Foreign,
    /// A request this interface answers by filling a buffer of the caller's.
    Request(Request),
    /// A request to move bytes or translate an address, answered in registers.
    Memory(MemoryRequest),
    /// This interface's, and refused before anything was done: the status the
    /// caller is owed.
    Refused(Status),
}

/// A validated request, as the host is to serve it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Request {
    /// What is being asked for.
    pub command: Command,
    /// Where the answer goes, as the calling guest's own linear address.
    pub buffer: u64,
    /// How many bytes of it the host may write, which is at least
    /// [`Command::bytes`].
    pub capacity: u64,
    /// The input block, for a command that takes one.
    pub input: Option<InputBlock>,
}

/// Where a command's input is, and how long.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InputBlock {
    /// The block's address, as the calling guest's own linear address.
    pub address: u64,
    /// How many bytes of it the host may read, which is at least
    /// [`Command::input_bytes`].
    pub length: u64,
}

/// Whether a command word belongs to this interface at all.
///
/// The selector alone decides it, before anything else in the word is read: a
/// word carrying it is this interface's even where the rest of it is refused,
/// and one without it is somebody else's however plausible the rest looks.
/// This is the question a host asks before it decides whose an intercepted
/// `VMMCALL` is, and [`decode`] asks it first.
#[must_use]
pub const fn claims(command: u64) -> bool {
    // The selector is the top doubleword of the command word, which a shift
    // leaves nothing above.
    (command >> SELECTOR_SHIFT) as u32 == SELECTOR
}

/// What the three registers of an intercepted `VMMCALL` say.
///
/// Pure, and the whole of the request-side validation: the selector, the
/// version, the command code, the two properties of a buffer that can be
/// judged without touching the guest's memory, and the same two of an input
/// block. What cannot be judged here is
/// whether the buffer is really the guest's to write, which needs the guest's
/// own page tables and is the host's to answer.
#[must_use]
pub const fn decode(command: u64, arguments: Arguments) -> Decoded {
    if !claims(command) {
        return Decoded::Foreign;
    }
    #[expect(
        clippy::cast_possible_truncation,
        reason = "the version and the code are the two words below the selector by definition"
    )]
    let (version, code) = ((command >> VERSION_SHIFT) as u16, command as u16);
    if version != VERSION {
        return Decoded::Refused(Status::Version);
    }
    let Some(command) = Command::from_code(code) else {
        return Decoded::Refused(Status::UnknownCommand);
    };
    if command.in_registers() {
        return decode_memory(command, arguments);
    }
    if arguments.fifth != 0 {
        return Decoded::Refused(Status::BadArgument);
    }
    if !arguments.first.is_multiple_of(ALIGNMENT) {
        return Decoded::Refused(Status::Misaligned);
    }
    if arguments.second < command.bytes() {
        return Decoded::Refused(Status::TooSmall);
    }
    let input = if command.takes_input() {
        if !arguments.third.is_multiple_of(ALIGNMENT) {
            return Decoded::Refused(Status::Misaligned);
        }
        if arguments.fourth < command.input_bytes() {
            return Decoded::Refused(Status::TooSmall);
        }
        Some(InputBlock {
            address: arguments.third,
            length: arguments.fourth,
        })
    } else if arguments.third != 0 || arguments.fourth != 0 {
        return Decoded::Refused(Status::BadArgument);
    } else {
        None
    };
    Decoded::Request(Request {
        command,
        buffer: arguments.first,
        capacity: arguments.second,
        input,
    })
}

/// What the registers of a memory command say.
///
/// Every rule here can be judged from the registers alone; whether the buffer
/// or the address is really reachable is for the host.
const fn decode_memory(command: Command, arguments: Arguments) -> Decoded {
    let Some(space) = MemorySpace::from_word(arguments.fourth) else {
        return Decoded::Refused(Status::BadArgument);
    };
    let refused = if matches!(command, Command::TRANSLATE_GVA) {
        arguments.second != 0 || arguments.third != 0
    } else {
        arguments.third > MAX_TRANSFER
    };
    if refused || (!command.linear() && arguments.fifth != 0) {
        return Decoded::Refused(Status::BadArgument);
    }
    Decoded::Memory(MemoryRequest {
        command,
        target: arguments.first,
        buffer: arguments.second,
        length: arguments.third,
        space,
        root: arguments.fifth,
    })
}

/// What became of a hypercall, as the caller reads it out of `RAX`.
///
/// Every refusal is a statement about the request rather than about the
/// machine, and none of them leaves the guest in a different state than it was
/// in: a call that was not served wrote nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
pub enum Status {
    /// Served. The buffer holds what was asked for.
    Ok = 0,
    /// The command word named a version of this interface the host does not
    /// implement.
    Version = 1,
    /// The selector and version were this interface's, and the code named no
    /// command it has.
    UnknownCommand = 2,
    /// The buffer address is not quadword aligned; see [`ALIGNMENT`].
    Misaligned = 3,
    /// The buffer is smaller than the command needs. Its required size is
    /// `size_of` the command's own structure, which the caller can ask this
    /// crate for rather than guess.
    TooSmall = 4,
    /// There is nowhere to put the answer: either the guest's own page tables
    /// do not translate the whole of the buffer, or they do and the host
    /// has not yet described the memory they translate to. For a memory
    /// command, the same of the memory it was asked to move, or of the
    /// caller's buffer, at the first byte.
    ///
    /// The second is not a refusal a caller has to live with. A guest's memory
    /// is described to the hypervisor as the guest touches it, so a caller
    /// that has written every page of its buffer — which anything that
    /// zeroed it has — has already ruled it out.
    Unreachable = 5,
    /// The buffer translates to memory that is not the guest's to write — the
    /// hypervisor's own, which a guest sees as zeroes — so nothing was written.
    /// For a memory command, the same of the memory it was asked to write.
    Unwritable = 6,
    /// The buffer was the guest's to write when it was checked and a write into
    /// it failed anyway, which is another processor of the same guest changing
    /// its tables while this one was being served. Part of the buffer may hold
    /// part of an answer, and its header is not written, so nothing can be read
    /// out of it.
    Faulted = 7,
    /// A register the command does not use was not zero, or the input block
    /// holds something the command does not define.
    BadArgument = 8,
    /// This image does not do what was asked: it is not built to trust its
    /// guest, and the memory command names a space that exists only in one
    /// that is, or the command is [`Command::STOP`] and the image does not
    /// trust its guest or has no report to show.
    Denied = 9,
    /// The command needs something an earlier call sets up, and none has.
    NotReady = 10,
}

/// How many statuses this interface defines.
pub const STATUSES: usize = Status::ALL.len();

impl Status {
    /// Every status, in the order of the words they travel as.
    pub const ALL: [Self; 11] = [
        Self::Ok,
        Self::Version,
        Self::UnknownCommand,
        Self::Misaligned,
        Self::TooSmall,
        Self::Unreachable,
        Self::Unwritable,
        Self::Faulted,
        Self::BadArgument,
        Self::Denied,
        Self::NotReady,
    ];

    /// The status a word names, or `None` for one this interface does not
    /// define — which is what a caller reads if it is talking to something
    /// other than this hypervisor.
    #[must_use]
    pub const fn from_word(word: u64) -> Option<Self> {
        Some(match word {
            0 => Self::Ok,
            1 => Self::Version,
            2 => Self::UnknownCommand,
            3 => Self::Misaligned,
            4 => Self::TooSmall,
            5 => Self::Unreachable,
            6 => Self::Unwritable,
            7 => Self::Faulted,
            8 => Self::BadArgument,
            9 => Self::Denied,
            10 => Self::NotReady,
            _ => return None,
        })
    }

    /// The word this status travels in `RAX` as.
    #[must_use]
    pub const fn word(self) -> u64 {
        self as u64
    }
}

impl Display for Status {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        let said = match self {
            Self::Ok => "the call was served",
            Self::Version => "the hypervisor does not implement this version of the interface",
            Self::UnknownCommand => "the hypervisor does not have the command that was asked for",
            Self::Misaligned => "the buffer address is not quadword aligned",
            Self::TooSmall => "the buffer is smaller than the command needs",
            Self::Unreachable => {
                "the guest's page tables do not translate the whole buffer, or the \
                                  hypervisor has not described what they translate to"
            }
            Self::Unwritable => "the buffer is not the guest's own memory to write",
            Self::Faulted => "the buffer stopped being writable while it was being written",
            Self::BadArgument => {
                "a register the command does not use was not zero, or its input is not valid"
            }
            Self::Denied => "this image is not built to trust its guest with that",
            Self::NotReady => "an earlier call the command depends on has not been made",
        };
        formatter.write_str(said)
    }
}

/// A structure of this interface, as the bytes it travels in a buffer as.
///
/// Implemented for the sections of a dump, and for the arrays of counts some
/// dumps carry whole, and for nothing else. Every one of
/// them is a `#[repr(C)]` layout of unsigned integers and arrays of them, with
/// no padding anywhere — which the assertions beside each of them enforce — so
/// every byte of one is an initialized byte of a field, and no arrangement of
/// those bytes is an invalid value of the type.
pub trait Wire: Sized {
    /// This value's bytes, in the order the ABI puts them in.
    fn wire(&self) -> &[u8] {
        // SAFETY: `Self` is one of the padding-free integer structures this
        // trait is implemented for, so all `size_of::<Self>()` bytes behind the
        // reference are initialized, and a shared borrow of them cannot outlive
        // the borrow of `self` they came from.
        unsafe { slice::from_raw_parts(core::ptr::from_ref(self).cast::<u8>(), size_of::<Self>()) }
    }
}

/// A run of quadwords has no padding and no invalid arrangement of its bytes.
impl<const N: usize> Wire for [u64; N] {}

#[cfg(test)]
mod tests {
    //! What both sides depend on being the same statement: a command word that
    //! round-trips, a refusal for every request-side rule, and an instruction
    //! that is somebody else's left alone.

    use super::{
        ALIGNMENT, Arguments, Command, Decoded, InputBlock, Request, SELECTOR, Status, VERSION,
        claims, decode,
    };
    use crate::{
        ApicDump, InjectBlock, InjectResult, MAX_TRANSFER, MachineDump, MemoryRequest, MemorySpace,
        NestedDump, NtosDump, NtosLayout, NtosTracking, VtpmDump, XhciDump, XhciList,
    };

    /// The arguments of a command that takes no input.
    fn buffer(address: u64, capacity: u64) -> Arguments {
        Arguments::buffer(address, capacity)
    }

    /// A command word with the parts of it this suite varies spelled out, so
    /// that a test naming a wrong version or a wrong code is not building one
    /// through the encoder it is testing.
    fn word(selector: u32, version: u16, code: u16) -> u64 {
        (u64::from(selector) << 32) | (u64::from(version) << 16) | u64::from(code)
    }

    #[test]
    fn a_command_travels_as_the_selector_the_version_and_its_own_code() {
        for (command, bytes) in [
            (Command::APIC_DUMP, size_of::<ApicDump>()),
            (Command::NESTED_DUMP, size_of::<NestedDump>()),
            (Command::MACHINE_DUMP, size_of::<MachineDump>()),
            (Command::VTPM_DUMP, size_of::<VtpmDump>()),
            (Command::XHCI_ENUMERATE, size_of::<XhciList>()),
            (Command::XHCI_INJECT, size_of::<InjectResult>()),
            (Command::XHCI_DUMP, size_of::<XhciDump>()),
            (Command::NTOS_INITIALIZE, size_of::<NtosTracking>()),
            (Command::NTOS_DUMP, size_of::<NtosDump>()),
            (Command::NTOS_TRACK, size_of::<NtosTracking>()),
            (Command::NTOS_UNTRACK, size_of::<NtosTracking>()),
            (Command::READ_GPA, 0),
            (Command::WRITE_GPA, 0),
            (Command::READ_GVA, 0),
            (Command::WRITE_GVA, 0),
            (Command::TRANSLATE_GVA, 0),
            (Command::STOP, 0),
            #[cfg(not(feature = "no-crash"))]
            (Command::HANG, 0),
        ] {
            assert_eq!(command.word(), word(SELECTOR, VERSION, command.code()));
            assert_eq!(Command::from_code(command.code()), Some(command));
            assert_eq!(command.bytes(), bytes as u64);
        }
    }

    #[test]
    fn a_request_decodes_to_the_command_and_the_buffer_it_named() {
        let arguments = Arguments::buffer(0x1_0000, size_of::<ApicDump>() as u64);
        assert_eq!(
            decode(Command::APIC_DUMP.word(), arguments),
            Decoded::Request(Request {
                command: Command::APIC_DUMP,
                buffer: arguments.first,
                capacity: arguments.second,
                input: None,
            })
        );
    }

    #[test]
    fn a_command_with_input_decodes_to_the_block_it_named() {
        let arguments = Arguments::with_input(
            0x1_0000,
            size_of::<InjectResult>() as u64,
            0x2_0000,
            InjectBlock::HEADER_BYTES as u64,
        );
        assert_eq!(
            decode(Command::XHCI_INJECT.word(), arguments),
            Decoded::Request(Request {
                command: Command::XHCI_INJECT,
                buffer: 0x1_0000,
                capacity: size_of::<InjectResult>() as u64,
                input: Some(InputBlock {
                    address: 0x2_0000,
                    length: InjectBlock::HEADER_BYTES as u64,
                }),
            })
        );
    }

    #[test]
    fn the_kernel_layout_is_the_input_of_the_command_that_initializes() {
        let capacity = size_of::<NtosTracking>() as u64;
        let layout = size_of::<NtosLayout>() as u64;
        assert!(Command::NTOS_INITIALIZE.takes_input());
        assert_eq!(Command::NTOS_INITIALIZE.input_bytes(), layout);
        assert!(matches!(
            decode(
                Command::NTOS_INITIALIZE.word(),
                Arguments::with_input(0x1_0000, capacity, 0x2_0000, layout)
            ),
            Decoded::Request(Request {
                input: Some(InputBlock {
                    address: 0x2_0000,
                    ..
                }),
                ..
            })
        ));
        assert_eq!(
            decode(
                Command::NTOS_INITIALIZE.word(),
                Arguments::with_input(0x1_0000, capacity, 0x2_0000, layout - 1)
            ),
            Decoded::Refused(Status::TooSmall)
        );
        assert_eq!(
            decode(
                Command::NTOS_INITIALIZE.word(),
                Arguments::with_input(0x1_0000, capacity, 0x2_0004, layout)
            ),
            Decoded::Refused(Status::Misaligned)
        );
    }

    #[test]
    fn an_input_block_that_could_not_be_read_is_refused() {
        let capacity = size_of::<InjectResult>() as u64;
        let header = InjectBlock::HEADER_BYTES as u64;
        for misaligned in 1..ALIGNMENT {
            assert_eq!(
                decode(
                    Command::XHCI_INJECT.word(),
                    Arguments::with_input(0x1_0000, capacity, 0x2_0000 + misaligned, header)
                ),
                Decoded::Refused(Status::Misaligned),
                "{misaligned} past a quadword"
            );
        }
        for length in [0, 1, header - 1] {
            assert_eq!(
                decode(
                    Command::XHCI_INJECT.word(),
                    Arguments::with_input(0x1_0000, capacity, 0x2_0000, length)
                ),
                Decoded::Refused(Status::TooSmall),
                "{length} bytes"
            );
        }
        // The answer's buffer is judged first, as for every command.
        assert_eq!(
            decode(
                Command::XHCI_INJECT.word(),
                Arguments::with_input(0x1_0001, capacity, 0x2_0000, header)
            ),
            Decoded::Refused(Status::Misaligned)
        );
    }

    #[test]
    fn a_command_without_input_refuses_one() {
        for command in [
            Command::APIC_DUMP,
            Command::NESTED_DUMP,
            Command::MACHINE_DUMP,
            Command::VTPM_DUMP,
            Command::VTPM_NV_READ,
            Command::XHCI_ENUMERATE,
            Command::XHCI_DUMP,
            Command::NTOS_DUMP,
            Command::NTOS_TRACK,
            Command::NTOS_UNTRACK,
        ] {
            assert!(!command.takes_input());
            assert_eq!(command.input_bytes(), 0);
            let capacity = command.bytes();
            for (input, length) in [(8, 0), (0, 8), (u64::MAX, u64::MAX)] {
                assert_eq!(
                    decode(
                        command.word(),
                        Arguments::with_input(0x1_0000, capacity, input, length)
                    ),
                    Decoded::Refused(Status::BadArgument),
                    "{command:?} with {input:#x} and {length}"
                );
            }
            assert!(matches!(
                decode(command.word(), buffer(0x1_0000, capacity)),
                Decoded::Request(_)
            ));
        }
    }

    #[test]
    fn an_instruction_that_is_not_this_interfaces_is_left_alone() {
        // The portal's own notifications go through the same instruction, and so
        // may anything else in the guest. None of them may be answered as a
        // hypercall, whatever else about the registers looks plausible.
        for foreign in [
            0,
            u64::MAX,
            u64::from_le_bytes(*b"EBS DONE"),
            word(SELECTOR.wrapping_add(1), VERSION, Command::APIC_DUMP.code()),
        ] {
            assert_eq!(
                decode(foreign, buffer(0x1_0000, u64::MAX)),
                Decoded::Foreign,
                "{foreign:#x}"
            );
        }
    }

    #[test]
    fn the_selector_alone_says_whose_a_word_is() {
        // A word this interface refuses is still this interface's: a caller from
        // another build is owed its refusal, not somebody else's answer.
        assert!(claims(word(SELECTOR, VERSION.wrapping_add(1), u16::MAX)));
        assert!(claims(Command::APIC_DUMP.word()));
        assert!(!claims(u64::from_le_bytes(*b"EBS DONE")));
        assert!(!claims(u64::from(SELECTOR)));
    }

    #[test]
    fn a_version_this_interface_does_not_have_is_refused_before_the_command_is_read() {
        // In that order deliberately: a caller from another build may be naming a
        // command code that has since come to mean something else, so the version
        // has to be judged first.
        for version in [VERSION.wrapping_sub(1), VERSION.wrapping_add(1), u16::MAX] {
            assert_eq!(
                decode(word(SELECTOR, version, 0xFFFF), buffer(0x1_0000, u64::MAX)),
                Decoded::Refused(Status::Version),
                "version {version}"
            );
        }
    }

    #[test]
    fn a_code_this_interface_does_not_have_is_refused() {
        let first_unknown = Command::DETOUR_DUMP.code() + 1;
        for code in [0, first_unknown, u16::MAX] {
            assert_eq!(
                decode(word(SELECTOR, VERSION, code), buffer(0x1_0000, u64::MAX)),
                Decoded::Refused(Status::UnknownCommand),
                "code {code}"
            );
        }
    }

    #[test]
    fn a_buffer_that_could_not_be_read_at_its_own_offsets_is_refused() {
        for misaligned in 1..ALIGNMENT {
            assert_eq!(
                decode(
                    Command::APIC_DUMP.word(),
                    buffer(0x1_0000 + misaligned, u64::MAX)
                ),
                Decoded::Refused(Status::Misaligned),
                "{misaligned} past a quadword"
            );
        }
    }

    #[test]
    fn a_buffer_shorter_than_the_answer_is_refused_rather_than_partly_filled() {
        let needed = Command::APIC_DUMP.bytes();
        assert_eq!(needed, size_of::<ApicDump>() as u64);
        for capacity in [0, 1, needed - 1] {
            assert_eq!(
                decode(Command::APIC_DUMP.word(), buffer(0x1_0000, capacity)),
                Decoded::Refused(Status::TooSmall),
                "{capacity} bytes"
            );
        }
        assert!(matches!(
            decode(Command::APIC_DUMP.word(), buffer(0x1_0000, needed)),
            Decoded::Request(_)
        ));
    }

    #[test]
    fn a_buffer_command_refuses_a_ninth_register() {
        for command in [Command::APIC_DUMP, Command::NTOS_TRACK] {
            let mut arguments = buffer(0x1_0000, command.bytes());
            arguments.fifth = 1;
            assert_eq!(
                decode(command.word(), arguments),
                Decoded::Refused(Status::BadArgument)
            );
        }
    }

    #[test]
    fn a_memory_command_decodes_from_its_registers_alone() {
        let arguments = Arguments::memory(0x1234, 0x7000, 64, MemorySpace::Guest, 0x5000);
        assert_eq!(
            decode(Command::READ_GVA.word(), arguments),
            Decoded::Memory(MemoryRequest {
                command: Command::READ_GVA,
                target: 0x1234,
                buffer: 0x7000,
                length: 64,
                space: MemorySpace::Guest,
                root: 0x5000,
            })
        );
        // No alignment is asked of the buffer or the address: bytes are moved.
        let odd = Arguments::memory(0x1235, 0x7001, 3, MemorySpace::Own, 0);
        assert!(matches!(
            decode(Command::WRITE_GPA.word(), odd),
            Decoded::Memory(_)
        ));
    }

    #[test]
    fn a_memory_command_that_could_not_be_served_is_refused() {
        let ok = Arguments::memory(0x1000, 0x7000, 16, MemorySpace::Own, 0);
        // More than one call moves.
        let long = Arguments {
            third: MAX_TRANSFER + 1,
            ..ok
        };
        // A space this version does not define.
        let space = Arguments { fourth: 3, ..ok };
        // Page tables for a command on a physical address.
        let root = Arguments { fifth: 1, ..ok };
        for (command, arguments) in [
            (Command::READ_GPA, long),
            (Command::READ_GVA, space),
            (Command::WRITE_GPA, root),
        ] {
            assert_eq!(
                decode(command.word(), arguments),
                Decoded::Refused(Status::BadArgument),
                "{command:?} with {arguments:?}"
            );
        }
        assert!(matches!(
            decode(
                Command::READ_GPA.word(),
                Arguments {
                    third: MAX_TRANSFER,
                    ..ok
                }
            ),
            Decoded::Memory(_)
        ));
        // A translation moves nothing, so a buffer or a length is a mistake.
        let translate = Arguments::memory(0x1000, 0, 0, MemorySpace::Own, 0);
        assert!(matches!(
            decode(Command::TRANSLATE_GVA.word(), translate),
            Decoded::Memory(_)
        ));
        for bad in [
            Arguments {
                second: 8,
                ..translate
            },
            Arguments {
                third: 8,
                ..translate
            },
        ] {
            assert_eq!(
                decode(Command::TRANSLATE_GVA.word(), bad),
                Decoded::Refused(Status::BadArgument)
            );
        }
    }

    #[test]
    fn every_status_round_trips_through_the_register_it_travels_in() {
        for (index, status) in Status::ALL.into_iter().enumerate() {
            assert_eq!(Status::from_word(status.word()), Some(status));
            assert_eq!(status.word(), index as u64, "the list is in word order");
        }
        // And a word from something that is not this hypervisor is not silently
        // read as one of them.
        assert_eq!(Status::from_word(u64::MAX), None);
    }
}
