//! Guest physical addresses the second set of page tables had no answer for.

use core::sync::atomic::{AtomicU64, Ordering};

use descriptors::Vector;
use emulate::{EmulateError, Fault, Outcome as Performed, Watched};
use log::{error, trace, warn};
use memory::NestedTables;
use nested::Nested;
use npt::{Outcome, RegionTag};
use partition::{Addressing, Partition};
use svm::{Event, exit::NestedPageFault};
use vcpu::{Flow, Vcpu};
use x86_64::PhysAddr;

use crate::deliver::Deliver;

/// Describes the region the guest touched, or steps it past an access that will
/// never succeed.
///
/// A fault here is ordinary: a guest's memory is described as it is touched, so
/// most of these are the guest reaching a region for the first time and the
/// answer is to describe it and resume.
///
/// `nested` is this processor's share of the guest's own guests, where the
/// image lets it run any. A guest that does may be executing `VMLOAD` or
/// `VMSAVE` without an exit, and an operand of either that reaches a region
/// nothing describes as memory faults here rather than exiting as the
/// instruction — so that is asked before the region is handed to whatever
/// answers for it, which could not perform either instruction.
pub(crate) fn exit(
    vcpu: &mut Vcpu,
    partition: &Partition,
    nested: Option<&Nested>,
    deliver: &mut impl Deliver,
) -> Flow {
    let cause = NestedPageFault::from_bits(vcpu.control().exit_info_1);
    let reported = vcpu.control().exit_info_2;
    // Not folded into an address the machine has. A guest physical address with
    // bits above what the entry format holds is one nothing describes, and
    // truncating it would answer for a different page — which is a guest told
    // that an address it cannot have is ordinary memory.
    let Ok(gpa) = PhysAddr::try_new(reported) else {
        return unreached(vcpu, partition, nested, deliver)
            .unwrap_or_else(|| unaddressable(reported));
    };
    match partition.resolve(gpa, cause) {
        Ok(Outcome::Filled) => Flow::Resume,
        Ok(Outcome::Refused) => step_over(vcpu, partition, None, deliver),
        Ok(Outcome::WalkRefused) => walk_refused(vcpu, gpa, deliver),
        Ok(Outcome::Interposed { tag }) => unreached(vcpu, partition, nested, deliver)
            .unwrap_or_else(|| interposed(vcpu, partition, tag, gpa, cause, None, deliver)),
        Ok(Outcome::Unaddressable) => {
            unreached(vcpu, partition, nested, deliver).unwrap_or_else(|| unaddressable(reported))
        }
        Ok(Outcome::Tracked { page }) => watched(vcpu, partition, page, gpa, cause, deliver),
        Err(error) => {
            leaving!("exits: nested fault at {gpa:#x} could not be resolved: {error}");
            Flow::Leave
        }
    }
}

/// Answers a nested page fault of a guest's guest the guest runs with nested
/// paging of its own, at an address the guest's tables `running` send to a
/// place this hypervisor answers for itself, as `outcome` says it answers
/// the guest's own access there.
///
/// The guest's guest is stepped past an access to the hypervisor's memory,
/// and its access to a device is performed against the device — its
/// instruction read and performed through the guest's tables, at the
/// address it faulted on. A walk of its own page tables that has to write
/// the hypervisor's memory raises the page fault its architecture gives it,
/// and an address the composed tables could not hold is one no machine has.
pub(crate) fn served(
    vcpu: &mut Vcpu,
    partition: &Partition,
    outcome: Outcome,
    running: Option<NestedTables>,
    deliver: &mut impl Deliver,
) -> Flow {
    let cause = NestedPageFault::from_bits(vcpu.control().exit_info_1);
    let reported = vcpu.control().exit_info_2;
    let gpa = PhysAddr::new_truncate(reported);
    match outcome {
        Outcome::Filled | Outcome::Tracked { .. } => Flow::Resume,
        Outcome::Refused => step_over(vcpu, partition, running, deliver),
        Outcome::WalkRefused => walk_refused(vcpu, gpa, deliver),
        Outcome::Interposed { tag } => {
            interposed(vcpu, partition, tag, gpa, cause, running, deliver)
        }
        Outcome::Unaddressable => unaddressable(reported),
    }
}

/// Performs the guest's write at `gpa` to a page whose writes are watched,
/// and tells what watches the page which of its bytes the write changed —
/// which the nested tables composed for the guest's guests are, the page
/// holding nested tables of the guest's.
///
/// A write that cannot be performed exactly is let through instead: the
/// tables composed from the page stop relying on its being watched, its
/// writes are given back, and the guest makes the write itself when it
/// executes the instruction again. Nothing is lost by that but the watching
/// — the trees composed from the page are emptied at every point the guest
/// flushes its guest's translations instead — so it is reported only as a
/// trace.
fn watched(
    vcpu: &mut Vcpu,
    partition: &Partition,
    page: PhysAddr,
    gpa: PhysAddr,
    cause: NestedPageFault,
    deliver: &mut impl Deliver,
) -> Flow {
    let Some(composing) = partition.composing() else {
        return unwatched(partition, page);
    };
    let addressing = Addressing::from_vcpu(vcpu);
    let performed = partition.with_memory(addressing, |guest| {
        emulate::watched(vcpu, guest, gpa, cause)
    });
    match performed {
        Ok(Watched::Written {
            offset,
            width,
            outcome,
        }) => {
            // Within one page, so the end is too.
            let end = offset.saturating_add(u16::try_from(width.bytes()).unwrap_or(u16::MAX));
            if composing.written(page, offset..end).flooded {
                trace!(
                    "exits: the guest's nested table at {page:#x} is written too often to watch"
                );
            }
            match outcome {
                Performed::DebugTrap { .. } => crate::instruction::debug_trap(vcpu, deliver),
                Performed::Stepped | Performed::Repeating | Performed::Faulted(_) => Flow::Resume,
            }
        }
        Ok(Watched::Faulted(fault)) => raise(vcpu, fault, deliver),
        Err(error) => {
            trace!(
                "exits: the guest's write to its nested table at {page:#x} is let through \
                 rather than performed: {error}"
            );
            composing.forsake(page);
            Flow::Resume
        }
    }
}

/// Lets the guest's write to a page whose writes are watched through, by
/// watching it no longer — for a guest nothing composes tables for, which
/// has no page watched for it.
///
/// The write was not performed and nothing here performs it: the page is
/// described as the guest's memory again, and the guest retrying the
/// instruction is what writes it. Giving the writes back grants permission,
/// so the barrier the change is handed to costs nothing.
fn unwatched(partition: &Partition, page: PhysAddr) -> Flow {
    match partition
        .untrack(page)
        .and_then(|change| partition.barrier(change))
    {
        Ok(()) => Flow::Resume,
        Err(error) => {
            leaving!("exits: the watched page at {page:#x} could not be given back: {error}");
            Flow::Leave
        }
    }
}

/// Completes the guest's `VMLOAD` or `VMSAVE` whose operand is not ordinary
/// memory, or answers `None` where the guest was not executing one.
fn unreached(
    vcpu: &mut Vcpu,
    partition: &Partition,
    nested: Option<&Nested>,
    deliver: &mut impl Deliver,
) -> Option<Flow> {
    crate::extension::unreached(vcpu, partition, nested?, deliver)
}

/// Lets whatever answers for a region answer this access.
///
/// The instruction is performed against the device rather than against the
/// memory the guest aimed it at, and the guest is stepped past it — except for
/// a repeated move with repetitions left, which is deliberately left to execute
/// again, and for one that established that the guest owes an exception, which
/// is delivered instead.
///
/// `tag` is the name the tables gave the region, out of the fault itself: the
/// same answer that said the address is not the hardware's to serve said which
/// region it is in, so nothing here asks a second time and no window exists in
/// which the two answers could differ.
///
/// `running` is the guest's tables for its guest where the access is that
/// guest's, run with nested paging of the guest's: `gpa` is then the guest's
/// guest's, and so is the instruction performed.
fn interposed(
    vcpu: &mut Vcpu,
    partition: &Partition,
    tag: RegionTag,
    gpa: PhysAddr,
    cause: NestedPageFault,
    running: Option<NestedTables>,
    deliver: &mut impl Deliver,
) -> Flow {
    match partition.dispatch(vcpu, tag, gpa, cause, running) {
        // Done, or stopped part way through a repeated move with its progress in
        // the guest's own registers. Either way the guest resumes and needs
        // nothing from us.
        Ok(Performed::Stepped | Performed::Repeating) => Flow::Resume,
        Ok(Performed::DebugTrap { .. }) => crate::instruction::debug_trap(vcpu, deliver),
        Ok(Performed::Faulted(fault)) => raise(vcpu, fault, deliver),
        Err(error) => unserviceable(vcpu, partition, gpa, error, running, deliver),
    }
}

/// Gives the guest the page fault its own architecture owes an address it
/// cannot translate.
///
/// The one nested fault stepping the guest over does not answer. What faulted
/// is a walk of the guest's own page tables — the processor reading a table the
/// guest put in memory the hypervisor owns and writing the bit that records the
/// access — so the instruction is not what needs performing: the translation it
/// waits for is, and nothing here can produce one. Resuming re-executes the
/// instruction and faults on the same walk, and stepping past it leaves the
/// next instruction to walk the same table.
///
/// So the guest is told what a real processor tells it when a translation
/// cannot be completed, which is the honest answer to a guest that pointed its
/// own page tables at memory it does not own.
///
/// The address the handler is given is the *guest physical* address of the
/// table the walk stopped at, because the exit reports no linear address at all
/// and there is none to be recovered — computing one would mean walking the
/// very tables that cannot be walked. It names the page the guest has to fix,
/// which is what the handler is for; the error code says a present page could
/// not be written, and leaves the privilege bit clear because the exit
/// describes the walk's own access and not the guest instruction's.
fn walk_refused(vcpu: &mut Vcpu, gpa: PhysAddr, deliver: &mut impl Deliver) -> Flow {
    error!(
        "exits: the guest's own page tables are at {gpa:#x}, which is memory it may not write; \
         raising a page fault in it rather than faulting on the same walk for ever"
    );
    raise(vcpu, Fault::page(gpa.as_u64(), WALK_REFUSED), deliver)
}

/// The page-fault error code a refused page-table walk is delivered with: a
/// write to a page that was present.
const WALK_REFUSED: u32 = 0b11;

/// Ends the guest over an address no machine could have given it.
///
/// Above what the processor can address, so nothing describes it and nothing
/// may: describing it would mean describing some other page, and a guest whose
/// access reached here has already been answered in a way no real machine
/// answers. There is no exception the architecture owes for it either — a real
/// machine simply has no such address — so the guest stops.
fn unaddressable(gpa: u64) -> Flow {
    leaving!(
        "exits: the guest reached {gpa:#x}, which is above the physical addresses this processor \
         has; no description of its memory can cover one"
    );
    Flow::Leave
}

/// Steps the guest past an access to a device that no device can be asked
/// about.
///
/// Scoped by *region* rather than by which failure it was, and that is the
/// decision: this is reached only for an address the nested tables trap, which
/// means a device aperture this hypervisor interposed on. A guest access to one
/// of those in a shape the emulator cannot perform — a width or alignment the
/// device does not decode, an access that begins in the region and ends outside
/// it, a locked read-modify-write — is the guest doing something the
/// architecture leaves undefined for the device it aimed at. Undefined is not
/// fatal: real hardware answers such an access with unpredictable data and goes
/// on executing, so dropping it and resuming is the closest thing to that, and
/// ending the guest over it would stop a physical processor for good over one
/// guest instruction.
///
/// Enumerating the failures instead would be the wrong seam. The same variant
/// covers a malformed guest access and a device answering the wrong width, so
/// it cannot tell a guest's mistake from a hypervisor's, and every refusal the
/// emulator grows later would have to be classified again — while a failure
/// anywhere *other* than a trapped region stays fatal on its own path:
/// resolving the address, and a region nothing answers for, are both above
/// this.
///
/// Reported when the count doubles, up to a ceiling, and counted always. The
/// shapes that reach here are ones a guest can execute in a loop, so a line per
/// access through a serial port with interrupts masked would be a worse denial
/// of service than the halt this replaces — while a line for the first alone
/// leaves every later one invisible, which is what made a guest quietly
/// dropping thousands of its own accesses look like a guest that had dropped
/// one. Doubling bounds the output to one line per bit of the counter; a guest
/// in a tight loop (a driver polling a trapped register, say) reaches the
/// [`REPORTED`] ceiling in milliseconds, so the report stops there and the line
/// at the ceiling says it is the last, leaving the quiet that follows reading
/// as settled rather than hung. Logged at warning level: dropping the access
/// and resuming is this hypervisor's architected answer to one real hardware
/// would answer with unpredictable data, not a fault of its own.
pub(crate) fn unserviceable(
    vcpu: &mut Vcpu,
    partition: &Partition,
    gpa: PhysAddr,
    error: EmulateError,
    running: Option<NestedTables>,
    deliver: &mut impl Deliver,
) -> Flow {
    if let Some(fault) = error.guest_fault() {
        return raise(vcpu, fault, deliver);
    }
    let seen = UNSERVICEABLE.fetch_add(1, Ordering::Relaxed) + 1;
    if seen <= REPORTED && seen.is_power_of_two() {
        let ending = if seen == REPORTED {
            ", the last of these this machine will report"
        } else {
            ", and the next line comes when that doubles"
        };
        warn!(
            "exits: the access to {gpa:#x} could not be performed: {error}; dropping it and \
             stepping the guest past it — {seen} so far on this machine{ending}"
        );
    }
    step_over(vcpu, partition, running, deliver)
}

/// How many accesses to a region this hypervisor answers for it has dropped
/// rather than performed, machine wide.
///
/// Never cleared: what it is for is that the first one is on the record, that a
/// guest cannot turn the rest into a stall, and that the rest are still
/// counted.
static UNSERVICEABLE: AtomicU64 = AtomicU64::new(0);

/// The dropped-access count at which the doubling report falls silent.
///
/// A power of two, so the `is_power_of_two` gate fires exactly on it and the
/// closing line is emitted. Twelve doublings is enough to make a burst's
/// pattern plain while a guest hammering a trapped register in a loop cannot
/// keep the log doubling for the life of the machine.
const REPORTED: u64 = 4096;

/// Gives the guest an exception its own instruction earned.
///
/// Not a hypervisor failure. The emulator established that the instruction it
/// was performing on the guest's behalf is one a real processor would have
/// faulted on — a misaligned operand where the encoding requires alignment, or
/// an address the guest's own tables do not describe — and the guest's handler
/// is where that belongs. A demand-paged operating system reaches this
/// constantly and expects to: it maps the page and the instruction runs again.
///
/// The instruction pointer is deliberately unchanged, so the handler returns to
/// the instruction rather than past it, and whatever progress a repeated move
/// made is already in the index and count registers.
pub(crate) fn raise(vcpu: &mut Vcpu, fault: Fault, deliver: &mut impl Deliver) -> Flow {
    let vector = Vector::new(fault.vector());
    let event = Event::exception_with_code(vector, fault.code());
    deliver.exception(vcpu, event, fault.address());
    Flow::Resume
}

/// Steps the guest past an access this hypervisor is not going to perform.
///
/// Two callers and one answer, because for both of them the only alternative is
/// a guest faulting on the same instruction forever. The hypervisor's own
/// memory reads as a shared page of zeroes and has no page behind it to take a
/// write; and an access to a trapped region that no device can be asked about
/// has nothing to perform either. So the instruction is decoded for its length
/// alone, whatever it moved is dropped, and the guest carries on after it —
/// read through the guest's tables `running` where the guest that exited is a
/// guest's guest the guest runs with nested paging of its own.
fn step_over(
    vcpu: &mut Vcpu,
    partition: &Partition,
    running: Option<NestedTables>,
    deliver: &mut impl Deliver,
) -> Flow {
    let addressing = Addressing::from_vcpu(vcpu);
    match partition.with_running_memory(running, addressing, |guest| emulate::next_rip(vcpu, guest))
    {
        Ok(next) => {
            vcpu.save_mut().rip = next;
            Flow::Resume
        }
        Err(error) => crate::instruction::failed(vcpu, error, deliver),
    }
}
