//! The guest's side of the call: the one instruction, and what it carries.
//!
//! `VMMCALL` is the whole mechanism. It has no privilege restriction, so this
//! is as usable from an ordinary process as from a kernel, and nothing here
//! needs to know which it is in.
//!
//! # What happens where there is no pulzar underneath
//!
//! The instruction is not one every machine has. A processor with no
//! virtualization extension enabled, and any hypervisor that does not intercept
//! it, raises an invalid-opcode exception — which reaches a hosted caller as
//! the signal its operating system delivers for one, and ends the process.
//! There is no way around it from inside the guest: pulzar deliberately answers
//! `CPUID` as though nothing were underneath the guest, so no feature bit
//! exists to ask first. A caller that might not be running under this
//! hypervisor has to be prepared for the fault, and every caller here is a
//! debugging tool run on purpose.
//!
//! A hypervisor that *does* intercept the instruction and is not this one sees
//! a command word whose top doubleword is [`SELECTOR`](crate::SELECTOR) — no
//! small number any other interface assigns — and answers with something this
//! crate reports as [`Answer::Unknown`] rather than reading as a status of its
//! own.

use core::arch::asm;

use crate::{
    ApicDump, Arguments, Command, DetourDump, DetourInstall, DetourRemove, Dump, InjectBlock,
    InjectResult, KprobeDump, KprobeInstall, KprobeRemove, LogDump, LogRequest, MachineDump,
    NestedDump, NtosDump, NtosLayout, NtosTracking, Status, VtpmDump, VtpmNv, XhciDump, XhciList,
};

/// Asks for everything the calling processor's interrupt controllers hold.
///
/// The safe way in, and the only one a reader needs: the buffer is a borrow of
/// a real structure, so its address and its capacity are the two things the
/// host has to be told and neither can be got wrong. What comes back says
/// whether the buffer was filled in; [`ApicDump::validate`] is what says it
/// holds a dump this build reads.
///
/// The caller's own bytes are left alone by every refusal. A host that will not
/// serve the call writes nothing at all.
pub fn apic_dump(into: &mut ApicDump) -> Answer {
    let arguments = Arguments::buffer(
        core::ptr::from_mut(into) as u64,
        size_of::<ApicDump>() as u64,
    );
    // SAFETY: the arguments name the borrowed structure itself, so the address
    // is memory the caller owns for exactly the capacity given, and it is
    // borrowed mutably for the whole of the call — nothing else may be reading
    // it while the host writes it. Every bit pattern of the structure is a
    // valid value of it, so whatever the host leaves behind is a value the
    // caller may go on to read.
    unsafe { issue(Command::APIC_DUMP, arguments) }
}

/// Asks for what the calling processor holds for its guest's own guests.
///
/// Safe for the reasons [`apic_dump`] is; [`Dump::validate`] is what says the
/// buffer holds a dump this build reads.
pub fn nested_dump(into: &mut NestedDump) -> Answer {
    copy_out(Command::NESTED_DUMP, into)
}

/// Asks for the machine's own numbers.
///
/// Safe for the reasons [`apic_dump`] is; [`Dump::validate`] is what says the
/// buffer holds a dump this build reads.
pub fn machine_dump(into: &mut MachineDump) -> Answer {
    copy_out(Command::MACHINE_DUMP, into)
}

/// Asks for the TPM of the hypervisor's own.
///
/// Safe for the reasons [`apic_dump`] is; [`Dump::validate`] is what says the
/// buffer holds a dump this build reads.
pub fn vtpm_dump(into: &mut VtpmDump) -> Answer {
    copy_out(Command::VTPM_DUMP, into)
}

/// Asks for the TPM's NV memory, to save so the TPM resumes from it.
///
/// Safe for the reasons [`apic_dump`] is; [`Dump::validate`] is what says the
/// buffer holds an answer this build reads, and its header's
/// [`VtpmNvPresent::BLOCK`](crate::VtpmNvPresent) bit whether the block was
/// read — it is not while the TPM is busy, and a reader asks again then.
pub fn vtpm_nv_read(into: &mut VtpmNv) -> Answer {
    copy_out(Command::VTPM_NV_READ, into)
}

/// Asks for the USB mice the hypervisor speaks for.
///
/// Safe for the reasons [`apic_dump`] is; [`Dump::validate`] is what says the
/// buffer holds a list this build reads.
pub fn xhci_enumerate(into: &mut XhciList) -> Answer {
    copy_out(Command::XHCI_ENUMERATE, into)
}

/// Asks for the numbers of the layer that speaks for the USB mice.
///
/// Safe for the reasons [`apic_dump`] is; [`Dump::validate`] is what says the
/// buffer holds a dump this build reads.
pub fn xhci_dump(into: &mut XhciDump) -> Answer {
    copy_out(Command::XHCI_DUMP, into)
}

/// Injects the events of `block` into the mice they name, and writes what
/// became of each into `into`.
///
/// Safe for the reasons [`apic_dump`] is, and the block is borrowed for the
/// whole of the call as well: only the bytes its count says carry events are
/// read. [`Dump::validate`] is what says `into` holds a result this build
/// reads.
pub fn xhci_inject(block: &InjectBlock, into: &mut InjectResult) -> Answer {
    let arguments = Arguments::with_input(
        core::ptr::from_mut(into) as u64,
        size_of::<InjectResult>() as u64,
        core::ptr::from_ref(block) as u64,
        block.bytes(),
    );
    // SAFETY: the arguments name the two borrowed structures themselves. The
    // buffer is memory the caller owns for exactly the capacity given and is
    // borrowed mutably for the whole of the call; the input is memory the
    // caller owns for the length given, which is within the block. Every
    // result is a padding-free run of unsigned integers, so whatever the host
    // leaves behind is a value of it the caller may go on to read.
    unsafe { issue(Command::XHCI_INJECT, arguments) }
}

/// Asks the hypervisor to stop the whole machine with a report, as a failure
/// would.
///
/// Returns only where the hypervisor will not: [`Status::Denied`] from an
/// image that does not trust its guest with the machine, or whatever a host
/// that is not this one answers.
#[must_use]
pub fn stop() -> Answer {
    // SAFETY: the arguments name no buffer and no input, so the host is given
    // no memory of the caller's to write or read.
    unsafe { issue(Command::STOP, Arguments::buffer(0, 0)) }
}

/// Asks the hypervisor to wedge this processor with interrupts disabled.
///
/// The watchdog's parent, not this processor, must detect the hang and draw
/// the report. Only a trusted-guest image with an armed watchdog accepts it.
/// Unsaved work is lost, and a reset is needed afterwards.
#[cfg(not(feature = "no-crash"))]
#[must_use]
pub fn hang() -> Answer {
    // SAFETY: no buffer or input is named, so the host accesses no memory of
    // the caller. The requested destructive operation is explicit in this API.
    unsafe { issue(Command::HANG, Arguments::buffer(0, 0)) }
}

/// Tells the hypervisor where the fields of a Windows kernel's structures are,
/// and writes the level it tracks at into `into`, which is none until
/// [`ntos_track`].
///
/// Safe for the reasons [`xhci_inject`] is, with `layout` in place of the
/// block: [`Dump::validate`] is what says `into` holds an answer this build
/// reads. A layout [`NtosLayout::validate`] refuses is refused here too, with
/// [`Status::BadArgument`].
pub fn ntos_initialize(layout: &NtosLayout, into: &mut NtosTracking) -> Answer {
    let arguments = Arguments::with_input(
        core::ptr::from_mut(into) as u64,
        size_of::<NtosTracking>() as u64,
        core::ptr::from_ref(layout) as u64,
        size_of::<NtosLayout>() as u64,
    );
    // SAFETY: the arguments name the two borrowed structures themselves. The
    // buffer is memory the caller owns for exactly the capacity given and is
    // borrowed mutably for the whole of the call; the input is memory the
    // caller owns for exactly the length given. Every answer is a padding-free
    // run of unsigned integers, so whatever the host leaves behind is a value
    // of it the caller may go on to read.
    unsafe { issue(Command::NTOS_INITIALIZE, arguments) }
}

/// Starts following the address spaces the calling guest loads to the
/// processes that own them, and writes the level it tracks at into `into`.
///
/// Safe for the reasons [`apic_dump`] is; refused with [`Status::NotReady`]
/// until [`ntos_initialize`] has said where to look.
pub fn ntos_track(into: &mut NtosTracking) -> Answer {
    copy_out(Command::NTOS_TRACK, into)
}

/// Stops following address spaces, so that the guest's writes of `CR3` are no
/// longer intercepted, and writes the level now tracked — none — into `into`.
///
/// Safe for the reasons [`apic_dump`] is.
pub fn ntos_untrack(into: &mut NtosTracking) -> Answer {
    copy_out(Command::NTOS_UNTRACK, into)
}

/// Asks what the hypervisor has learned of the guest's Windows kernel.
///
/// Safe for the reasons [`apic_dump`] is; [`Dump::validate`] is what says the
/// buffer holds a dump this build reads.
pub fn ntos_dump(into: &mut NtosDump) -> Answer {
    copy_out(Command::NTOS_DUMP, into)
}

/// Installs or updates a kernel-function hardware breakpoint and writes the
/// updated slot snapshot into `into`.
pub fn kprobe_install(spec: &KprobeInstall, into: &mut KprobeDump) -> Answer {
    let arguments = Arguments::with_input(
        core::ptr::from_mut(into) as u64,
        size_of::<KprobeDump>() as u64,
        core::ptr::from_ref(spec) as u64,
        size_of::<KprobeInstall>() as u64,
    );
    // SAFETY: `into` and `spec` are live borrows for the whole hypercall,
    // properly aligned, and both types implement `Wire` with no padding.
    unsafe { issue(Command::KPROBE_INSTALL, arguments) }
}

/// Removes one installed kernel-function hardware breakpoint by address and
/// writes the updated slot snapshot into `into`.
pub fn kprobe_remove(spec: &KprobeRemove, into: &mut KprobeDump) -> Answer {
    let arguments = Arguments::with_input(
        core::ptr::from_mut(into) as u64,
        size_of::<KprobeDump>() as u64,
        core::ptr::from_ref(spec) as u64,
        size_of::<KprobeRemove>() as u64,
    );
    // SAFETY: `into` and `spec` are live borrows for the whole hypercall,
    // properly aligned, and both types implement `Wire` with no padding.
    unsafe { issue(Command::KPROBE_REMOVE, arguments) }
}

/// Removes all installed kernel-function hardware breakpoints and writes the
/// cleared snapshot into `into`.
pub fn kprobe_clear(into: &mut KprobeDump) -> Answer {
    copy_out(Command::KPROBE_CLEAR, into)
}

/// Snapshots all kernel-function hardware breakpoints and counters into `into`.
pub fn kprobe_dump(into: &mut KprobeDump) -> Answer {
    copy_out(Command::KPROBE_DUMP, into)
}

/// Installs or updates an NPT execute-trap kernel-function detour and writes
/// the updated slot snapshot into `into`.
pub fn detour_install(spec: &DetourInstall, into: &mut DetourDump) -> Answer {
    let arguments = Arguments::with_input(
        core::ptr::from_mut(into) as u64,
        size_of::<DetourDump>() as u64,
        core::ptr::from_ref(spec) as u64,
        size_of::<DetourInstall>() as u64,
    );
    // SAFETY: `into` and `spec` are live borrows for the whole hypercall,
    // properly aligned, and both types implement `Wire` with no padding.
    unsafe { issue(Command::DETOUR_INSTALL, arguments) }
}

/// Removes one installed NPT execute-trap detour by address and writes the
/// updated slot snapshot into `into`.
pub fn detour_remove(spec: &DetourRemove, into: &mut DetourDump) -> Answer {
    let arguments = Arguments::with_input(
        core::ptr::from_mut(into) as u64,
        size_of::<DetourDump>() as u64,
        core::ptr::from_ref(spec) as u64,
        size_of::<DetourRemove>() as u64,
    );
    // SAFETY: `into` and `spec` are live borrows for the whole hypercall,
    // properly aligned, and both types implement `Wire` with no padding.
    unsafe { issue(Command::DETOUR_REMOVE, arguments) }
}

/// Removes all installed NPT execute-trap detours and writes the cleared
/// snapshot into `into`.
pub fn detour_clear(into: &mut DetourDump) -> Answer {
    copy_out(Command::DETOUR_CLEAR, into)
}

/// Snapshots all NPT execute-trap detours and counters into `into`.
pub fn detour_dump(into: &mut DetourDump) -> Answer {
    copy_out(Command::DETOUR_DUMP, into)
}

/// Snapshots the hypervisor's in-memory log ring buffer into `into`, returning
/// only the bytes written after `cursor`.
///
/// Pass `cursor` zero for everything the ring still holds. To stream, pass back
/// the [`LogDump::total_written`] of the previous call: each call then returns
/// only what was logged since, and [`LogDump::lost`] reports any gap the reader
/// fell behind by.
pub fn log_dump(into: &mut LogDump, cursor: u64) -> Answer {
    let request = LogRequest { cursor };
    let arguments = Arguments::with_input(
        core::ptr::from_mut(into) as u64,
        size_of::<LogDump>() as u64,
        core::ptr::from_ref(&request) as u64,
        size_of::<LogRequest>() as u64,
    );
    // SAFETY: `into` is a live mutable borrow for the whole call and `request`
    // a live shared one, both properly aligned, and `LogDump` and `LogRequest`
    // implement `Wire` with no padding.
    unsafe { issue(Command::LOG_DUMP, arguments) }
}

/// Issues `command`, whose answer is a `D`, into the borrowed `into`.
fn copy_out<D: Dump>(command: Command, into: &mut D) -> Answer {
    let arguments = Arguments::buffer(core::ptr::from_mut(into) as u64, size_of::<D>() as u64);
    // SAFETY: the arguments name the borrowed structure itself, so the address
    // is memory the caller owns for exactly the capacity given, and it is
    // borrowed mutably for the whole of the call. Every dump is a padding-free
    // run of unsigned integers, so whatever the host leaves behind is a value of
    // it the caller may go on to read.
    unsafe { issue(command, arguments) }
}

/// Issues `command` with `arguments`, and answers with what came back.
///
/// The register convention in one place: the command word in `RAX`, the five
/// argument words in `RDI`, `RSI`, `RDX`, `R8` and `R9`, the status back in
/// `RAX`. The commands that need more answer in registers of their own, which
/// [`memory`](crate::read_gpa) describes.
/// Nothing else is read and nothing else is written, and the assembly claims no
/// more than that — in particular it does not promise to leave the stack alone,
/// because the exception a machine with no hypervisor raises for this
/// instruction is delivered on the caller's own stack.
///
/// `RBX` would be the conventional third register of such a convention and is
/// deliberately not used: Rust's inline assembly reserves it, so no operand can
/// name it and a caller would have to move it by hand around every call.
///
/// # Safety
///
/// The first two argument words describe a buffer the host will write: the
/// first is its address, in the caller's own linear addresses, and the second
/// is how many bytes of it the host may write. The address must name memory the
/// caller owns for at least that many bytes, and nothing else may be reading it
/// for the duration of the call — the host writes it while the caller is
/// stopped inside the instruction. The bytes written are the command's own
/// structure, every bit pattern of which must be a valid value of whatever the
/// caller holds there.
///
/// The last two describe an input block the host will read, where the command
/// takes one, in the same terms, and are zero otherwise. The block must not be
/// written by anything else for the duration of the call.
#[must_use]
pub unsafe fn issue(command: Command, arguments: Arguments) -> Answer {
    let answered: u64;
    // SAFETY: the caller guarantees the buffer the argument words name. The
    // block reads and writes memory as far as the compiler is concerned, which
    // is what keeps the buffer from being cached across it, and clobbers
    // nothing beyond the one output register.
    unsafe {
        asm!(
            "vmmcall",
            inlateout("rax") command.word() => answered,
            in("rdi") arguments.first,
            in("rsi") arguments.second,
            in("rdx") arguments.third,
            in("r8") arguments.fourth,
            in("r9") arguments.fifth,
        );
    }
    Answer::of(answered)
}

/// What a hypercall answered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    /// A status this interface defines.
    Status(Status),
    /// A word this interface does not define, carried as it came back.
    ///
    /// Which is what a caller gets from a hypervisor that intercepts the
    /// instruction and is not this one, and from a pulzar built with statuses
    /// this reader does not have.
    Unknown(u64),
}

impl Answer {
    /// What a returned word says.
    #[must_use]
    pub const fn of(word: u64) -> Self {
        match Status::from_word(word) {
            Some(status) => Self::Status(status),
            None => Self::Unknown(word),
        }
    }

    /// Whether the call was served.
    #[must_use]
    pub const fn served(self) -> bool {
        matches!(self, Self::Status(Status::Ok))
    }
}
