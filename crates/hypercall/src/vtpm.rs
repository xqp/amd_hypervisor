//! The TPM of the hypervisor's own, as it travels to a reader.
//!
//! What became of taking the machine's TPM over, and where it stopped if it
//! did; the TPM's own guest, and how it failed if it did; the interface the
//! guest drives the TPM through, as its registers read now; what the guest's
//! commands came to; and how the TPM was given time.
//!
//! # Whose numbers
//!
//! The machine's, every one: there is one TPM, and its interface is polled on
//! one processor, so nothing here depends on which processor answers. Times
//! are moments and spans of the timestamp counter, at the rate
//! [`VtpmSchedule::hz`] gives.
//!
//! An image built without the TPM answers the call with none of the sections
//! present.

use bitflags::bitflags;

use crate::{Dump, Wire, dump::DumpHeader};

/// The TPM of the hypervisor's own.
///
/// The answer to [`Command::VTPM_DUMP`](crate::Command::VTPM_DUMP).
#[derive(Debug)]
#[repr(C)]
pub struct VtpmDump {
    /// What this is, and which of the sections below hold anything.
    pub header: DumpHeader<VtpmPresent>,
    /// What became of taking the machine's TPM over.
    pub takeover: VtpmTakeover,
    /// The TPM's own guest.
    pub enclave: VtpmEnclave,
    /// The interface the guest drives the TPM through.
    pub interface: VtpmInterface,
    /// What the guest's commands came to.
    pub commands: VtpmCommands,
    /// How the TPM was given time.
    pub schedule: VtpmSchedule,
}

impl VtpmDump {
    /// A buffer with nothing in it, which is what a caller passes in.
    #[must_use]
    pub const fn zeroed() -> Self {
        Self {
            header: DumpHeader {
                magic: 0,
                present: VtpmPresent::empty(),
                version: 0,
                bytes: 0,
                cpu_index: 0,
                apic_id: 0,
                cpl: 0,
                processors: 0,
            },
            takeover: VtpmTakeover {
                outcome: 0,
                stage: 0,
                firmware_method: 0,
                presented_method: 0,
                error: [0; ERROR_BYTES],
            },
            enclave: VtpmEnclave {
                flags: EnclaveFlags::empty(),
                generation: 0,
                request_sequence: 0,
                status_sequence: 0,
                status: 0,
                fault_code: 0,
                fault_info: [0; 2],
                fault_rip: 0,
            },
            interface: VtpmInterface {
                control: 0,
                first_page: 0,
                command_at: 0,
                response_at: 0,
                command_size: 0,
                response_size: 0,
                pages: 0,
                flags: InterfaceFlags::empty(),
                interface: 0,
                locality_state: 0,
                locality_status: 0,
                request: 0,
                status: 0,
                cancel: 0,
                start: 0,
                sequence: 0,
            },
            commands: VtpmCommands {
                polls: 0,
                started: 0,
                completed: 0,
                refused: 0,
                dropped: 0,
                cancels: 0,
                last_command: 0,
                last_response: 0,
                last_started: 0,
                last_completed: 0,
                latency_total: 0,
                latency_max: 0,
            },
            schedule: VtpmSchedule {
                hz: 0,
                ticks: 0,
                starving: 0,
                calls: 0,
                slices: [0; SLICE_KINDS],
                endings: [0; SLICE_ENDINGS],
                running: 0,
                work: 0,
                slice: 0,
                duty: 0,
            },
        }
    }
}

impl Dump for VtpmDump {
    type Present = VtpmPresent;

    /// `"PULZVTPM"`.
    const MAGIC: u64 = u64::from_le_bytes(*b"PULZVTPM");

    fn header(&self) -> &DumpHeader<VtpmPresent> {
        &self.header
    }
}

impl Wire for DumpHeader<VtpmPresent> {}

/// The TPM's NV memory, saved so the TPM resumes from the state it holds after
/// a power cycle.
///
/// The answer to [`Command::VTPM_NV_READ`](crate::Command::VTPM_NV_READ). The
/// block is present only where the TPM was idle enough to read it unchanging; a
/// reader that finds it absent asks again once the TPM has nothing else to do.
/// An image built without the TPM answers with the block absent.
#[derive(Debug)]
#[repr(C)]
pub struct VtpmNv {
    /// What this is, and whether the block below holds anything.
    pub header: DumpHeader<VtpmNvPresent>,
    /// The TPM's NV memory, byte for byte.
    pub block: [u8; crate::VTPM_NV_BYTES],
}

impl VtpmNv {
    /// A buffer with nothing in it, which is what a caller passes in.
    #[must_use]
    pub const fn zeroed() -> Self {
        Self {
            header: DumpHeader {
                magic: 0,
                present: VtpmNvPresent::empty(),
                version: 0,
                bytes: 0,
                cpu_index: 0,
                apic_id: 0,
                cpl: 0,
                processors: 0,
            },
            block: [0; crate::VTPM_NV_BYTES],
        }
    }
}

impl Dump for VtpmNv {
    type Present = VtpmNvPresent;

    /// `"PULZVTNV"`.
    const MAGIC: u64 = u64::from_le_bytes(*b"PULZVTNV");

    fn header(&self) -> &DumpHeader<VtpmNvPresent> {
        &self.header
    }
}

impl Wire for DumpHeader<VtpmNvPresent> {}

bitflags! {
    /// Which sections of a [`VtpmNv`] hold anything.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    #[repr(transparent)]
    pub struct VtpmNvPresent: u64 {
        /// The block of NV memory was read.
        const BLOCK = 1 << 0;
    }
}

/// The NV answer is its header and its block with nothing between them.
const _: () = assert!(
    size_of::<DumpHeader<VtpmNvPresent>>() == 40
        && size_of::<VtpmNv>() == size_of::<DumpHeader<VtpmNvPresent>>() + crate::VTPM_NV_BYTES
        && align_of::<VtpmNv>() as u64 == crate::ALIGNMENT,
    "the TPM NV answer has padding between its header and block, or is misaligned for a buffer",
);

/// What became of taking the machine's TPM over.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct VtpmTakeover {
    /// How it ended, as [`Outcome`] encodes it.
    pub outcome: u32,
    /// The step it stopped at, as [`Stage`] encodes it, where it stopped
    /// short of presenting the TPM.
    pub stage: u32,
    /// The start method firmware's TPM2 table gave, or
    /// [`UNKNOWN`](crate::UNKNOWN) where it was not read.
    pub firmware_method: u32,
    /// The start method the table gives now, or [`UNKNOWN`](crate::UNKNOWN)
    /// where it was not read.
    pub presented_method: u32,
    /// Why it stopped, as text, padded with zeroes.
    pub error: [u8; ERROR_BYTES],
}

impl Wire for VtpmTakeover {}

/// How taking the machine's TPM over ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Outcome {
    /// It has not been tried: firmware's boot services have not ended.
    Pending = 0,
    /// The TPM is presented in the machine's TPM's place.
    Presented = 1,
    /// It stopped before anything of the guest's changed, which keeps the
    /// machine's TPM.
    Kept = 2,
    /// It stopped once some of the interface's pages were the hypervisor's,
    /// which leaves the interface served in those.
    Partial = 3,
}

impl Outcome {
    /// The outcome a word names, or `None` for one this ABI does not define.
    #[must_use]
    pub const fn from_word(word: u32) -> Option<Self> {
        Some(match word {
            0 => Self::Pending,
            1 => Self::Presented,
            2 => Self::Kept,
            3 => Self::Partial,
            _ => return None,
        })
    }

    /// The word this outcome travels as.
    #[must_use]
    pub const fn word(self) -> u32 {
        self as u32
    }

    /// What to call it in a report.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Pending => "not tried yet",
            Self::Presented => "presented in the machine's TPM's place",
            Self::Kept => "stopped, and the machine keeps its own TPM",
            Self::Partial => "stopped with part of the interface presented",
        }
    }
}

/// The step taking the machine's TPM over stopped at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Stage {
    /// It did not stop.
    None = 0,
    /// The TPM of the hypervisor's own was never started.
    Started = 1,
    /// Firmware's TPM2 table was looked up.
    Table = 2,
    /// The machine's TPM was read.
    Read = 3,
    /// Where the machine's TPM is was judged presentable.
    Geometry = 4,
    /// The machine's banks were allocated.
    Allocate = 5,
    /// The machine's registers' values were imported.
    Import = 6,
    /// The hierarchies were locked down.
    Lockdown = 7,
    /// The tick the interface is polled on was armed.
    Tick = 8,
    /// The interface's pages were copied into the hypervisor's frames.
    Memory = 9,
    /// The guest's pages were backed by those frames.
    Back = 10,
}

impl Stage {
    /// The stage a word names, or `None` for one this ABI does not define.
    #[must_use]
    pub const fn from_word(word: u32) -> Option<Self> {
        Some(match word {
            0 => Self::None,
            1 => Self::Started,
            2 => Self::Table,
            3 => Self::Read,
            4 => Self::Geometry,
            5 => Self::Allocate,
            6 => Self::Import,
            7 => Self::Lockdown,
            8 => Self::Tick,
            9 => Self::Memory,
            10 => Self::Back,
            _ => return None,
        })
    }

    /// The word this stage travels as.
    #[must_use]
    pub const fn word(self) -> u32 {
        self as u32
    }

    /// What to call it in a report.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Started => "starting the TPM",
            Self::Table => "finding firmware's TPM2 table",
            Self::Read => "reading the machine's TPM",
            Self::Geometry => "placing the interface",
            Self::Allocate => "allocating the machine's banks",
            Self::Import => "importing the machine's registers",
            Self::Lockdown => "locking the hierarchies down",
            Self::Tick => "arming the poll's tick",
            Self::Memory => "copying the interface's pages",
            Self::Back => "backing the guest's pages",
        }
    }
}

/// The TPM's own guest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct VtpmEnclave {
    /// What is true of it.
    pub flags: EnclaveFlags,
    /// Which generation of the processor's vector extensions the
    /// cryptography's state is set aside for, as [`Generation`] encodes it.
    pub generation: u32,
    /// The sequence of the last request the hypervisor made of it.
    pub request_sequence: u32,
    /// The sequence of the last request it answered.
    pub status_sequence: u32,
    /// What came of that request: zero if it was done, else the TPM's response
    /// code for why not.
    pub status: u32,
    /// The exit it failed with, where [`EnclaveFlags::FAULTED`].
    pub fault_code: u64,
    /// What the processor reported with that exit.
    pub fault_info: [u64; 2],
    /// Where it was.
    pub fault_rip: u64,
}

impl Wire for VtpmEnclave {}

/// Which generation of the processor's vector extensions the TPM's guest
/// computes with the state of.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Generation {
    /// AVX2.
    Avx2 = 1,
    /// AVX-512.
    Avx512 = 2,
}

impl Generation {
    /// The generation a word names, or `None` for one this ABI does not
    /// define.
    #[must_use]
    pub const fn from_word(word: u32) -> Option<Self> {
        Some(match word {
            1 => Self::Avx2,
            2 => Self::Avx512,
            _ => return None,
        })
    }

    /// The word this generation travels as.
    #[must_use]
    pub const fn word(self) -> u32 {
        self as u32
    }

    /// What to call it in a report.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Avx2 => "AVX2",
            Self::Avx512 => "AVX-512",
        }
    }
}

/// The interface the guest drives the TPM through.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct VtpmInterface {
    /// The control area.
    pub control: u64,
    /// The first page the interface occupies.
    pub first_page: u64,
    /// The command buffer.
    pub command_at: u64,
    /// The response buffer.
    pub response_at: u64,
    /// How many bytes the command buffer is said to hold.
    pub command_size: u32,
    /// How many bytes the response buffer is said to hold.
    pub response_size: u32,
    /// How many pages the interface occupies.
    pub pages: u32,
    /// What is true of it.
    pub flags: InterfaceFlags,
    /// The interface identifier's low half, as presented, where
    /// [`InterfaceFlags::LOCALITIES`].
    pub interface: u32,
    /// Locality 0's state register, where [`InterfaceFlags::LOCALITIES`].
    pub locality_state: u32,
    /// Locality 0's status register, where [`InterfaceFlags::LOCALITIES`].
    pub locality_status: u32,
    /// The control area's request register.
    pub request: u32,
    /// Its status register.
    pub status: u32,
    /// Its cancel register.
    pub cancel: u32,
    /// Its start register.
    pub start: u32,
    /// The mailbox sequence of the command running, where
    /// [`InterfaceFlags::RUNNING`].
    pub sequence: u32,
}

impl Wire for VtpmInterface {}

/// What the guest's commands came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct VtpmCommands {
    /// How many times the interface was polled.
    pub polls: u64,
    /// How many commands were started: found by their start register and
    /// handed to the TPM, or answered at once where it had failed.
    pub started: u64,
    /// How many of them finished.
    pub completed: u64,
    /// How many were answered with the response of a TPM in failure mode.
    pub refused: u64,
    /// How many starts were dropped, set by a locality not holding the TPM.
    pub dropped: u64,
    /// How many cancels were passed on to the TPM.
    pub cancels: u64,
    /// The command code of the last command started.
    pub last_command: u64,
    /// The response code of the last command finished.
    pub last_response: u64,
    /// When the last command was found started.
    pub last_started: u64,
    /// When the last command was found finished.
    pub last_completed: u64,
    /// Ticks from found started to found finished, over every command.
    pub latency_total: u64,
    /// The most ticks any one command took.
    pub latency_max: u64,
}

impl Wire for VtpmCommands {}

/// How the TPM was given time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct VtpmSchedule {
    /// Ticks of the timestamp counter in a second.
    pub hz: u64,
    /// How many times the duty tick ran.
    pub ticks: u64,
    /// How many of those found work that had waited too long.
    pub starving: u64,
    /// How many times a processor was asked for its time.
    pub calls: u64,
    /// Slices run, in a halt, in a wait, and forced, in that order.
    pub slices: [u64; SLICE_KINDS],
    /// How slices ended: the TPM idle, stopped, the TPM busy elsewhere, and
    /// the TPM failed, in that order.
    pub endings: [u64; SLICE_ENDINGS],
    /// Ticks spent running the TPM's guest, over every slice.
    pub running: u64,
    /// When the work there is was left waiting, or zero for none.
    pub work: u64,
    /// One past the position of the processor running a slice, or zero.
    pub slice: u64,
    /// One past the position of the processor carrying the tick, or zero.
    pub duty: u64,
}

impl Wire for VtpmSchedule {}

bitflags! {
    /// Which sections of a TPM dump hold anything.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    #[repr(transparent)]
    pub struct VtpmPresent: u64 {
        /// The image has a TPM of its own, and the takeover's record was read.
        const TAKEOVER = 1 << 0;
        /// The TPM's guest was loaded.
        const ENCLAVE = 1 << 1;
        /// The interface is presented, and its registers were read.
        const INTERFACE = 1 << 2;
        /// The interface's counts were read.
        const COMMANDS = 1 << 3;
        /// The scheduler is running, and its counts were read.
        const SCHEDULE = 1 << 4;
    }

    /// What is true of the TPM's guest.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    #[repr(transparent)]
    pub struct EnclaveFlags: u64 {
        /// Its TPM is powered on.
        const STARTED = 1 << 0;
        /// It failed, and is not run again.
        const FAILED = 1 << 1;
        /// It failed by an exit it was never meant to make, which is recorded.
        const FAULTED = 1 << 2;
    }

    /// What is true of the interface.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    #[repr(transparent)]
    pub struct InterfaceFlags: u32 {
        /// It has locality pages, locality 0's live.
        const LOCALITIES = 1 << 0;
        /// A command is running.
        const RUNNING = 1 << 1;
    }
}

/// How many bytes of text say why taking the machine's TPM over stopped.
pub const ERROR_BYTES: usize = 128;

/// How many kinds of slice there are.
pub const SLICE_KINDS: usize = 3;

/// How many ways a slice can end.
pub const SLICE_ENDINGS: usize = 4;

/// Every section is a padding-free run of unsigned integers — the sum of its
/// fields — which is what makes [`Wire`] sound for it.
const _: () = assert!(
    size_of::<DumpHeader<VtpmPresent>>() == 40
        && size_of::<VtpmTakeover>() == 16 + ERROR_BYTES
        && size_of::<VtpmEnclave>() == 56
        && size_of::<VtpmInterface>() == 4 * 8 + 12 * 4
        && size_of::<VtpmCommands>() == 12 * 8
        && size_of::<VtpmSchedule>() == (8 + SLICE_KINDS + SLICE_ENDINGS) * 8,
    "a section of the TPM dump has changed size, so its fields no longer pack without padding",
);

/// And the dump is its sections with nothing between them.
const _: () = assert!(
    size_of::<VtpmDump>()
        == size_of::<DumpHeader<VtpmPresent>>()
            + size_of::<VtpmTakeover>()
            + size_of::<VtpmEnclave>()
            + size_of::<VtpmInterface>()
            + size_of::<VtpmCommands>()
            + size_of::<VtpmSchedule>()
        && align_of::<VtpmDump>() as u64 == crate::ALIGNMENT,
    "the TPM dump has padding between its sections, or is aligned other than a buffer must be",
);

#[cfg(test)]
mod tests {
    //! A header a reader can tell from its own zeroes, every encoding round
    //! tripped, and sections that are their own bytes.

    use super::{Generation, Outcome, Stage, VtpmDump, VtpmPresent};
    use crate::{Dump, DumpHeader, Mismatch, Wire};

    #[test]
    fn a_written_header_is_the_one_this_build_reads() {
        let mut dump = VtpmDump::zeroed();
        assert_eq!(dump.validate(), Err(Mismatch::Magic { magic: 0 }));
        dump.header = DumpHeader::new::<VtpmDump>(VtpmPresent::all(), 0, 0, 3, 1);
        assert_eq!(dump.validate(), Ok(()));
    }

    #[test]
    fn every_encoding_round_trips() {
        for outcome in [
            Outcome::Pending,
            Outcome::Presented,
            Outcome::Kept,
            Outcome::Partial,
        ] {
            assert_eq!(Outcome::from_word(outcome.word()), Some(outcome));
        }
        for word in 0..=10 {
            let stage = Stage::from_word(word).expect("a stage");
            assert_eq!(stage.word(), word);
            assert!(!stage.name().is_empty());
        }
        assert_eq!(Stage::from_word(11), None);
        for generation in [Generation::Avx2, Generation::Avx512] {
            assert_eq!(Generation::from_word(generation.word()), Some(generation));
        }
        assert_eq!(Generation::from_word(0), None);
    }

    #[test]
    fn a_section_travels_as_exactly_its_own_bytes() {
        let dump = VtpmDump::zeroed();
        assert_eq!(dump.takeover.wire().len(), size_of_val(&dump.takeover));
        assert_eq!(dump.schedule.wire().len(), size_of_val(&dump.schedule));
    }
}
