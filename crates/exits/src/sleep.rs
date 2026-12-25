//! The guest's sleeps: its halts, its monitored waits, and its reads of the
//! ports the machine's idle states are entered by — at either level, each
//! answered by the host sleeping in the guest's place, as the guest asked, for
//! as long as nothing the guest is owed would wake it.
//!
//! Whatever is owed the guest is decided here and handed over at an entry, and
//! a processor asleep in its guest is one no entry reaches: an interrupt owed
//! and not yet injected is not something the hardware wakes a halt, a masked
//! `MWAIT` or an idle state for, whoever delivers the guest's interrupts. So a
//! sleep is answered here wherever something may be owed during it.
//!
//! # The monitored waits left to the guest
//!
//! Where the host delivers the guest's interrupts and an entry leaves nothing
//! waiting, nothing can be owed during a wait: whatever arrives later is a
//! physical interrupt or a peer's, either of which makes the processor leave
//! the guest, out of the wait as out of any other instruction. [`intercept`]
//! then lets the guest's `MONITOR` and `MWAIT` run, which spares two exits a
//! wait and lets a peer's store end it with none. The exit an arrival takes
//! ends the hardware's monitor, so a wait after it completes at once, as the
//! architecture allows of every wait.
//!
//! # One path, in one order
//!
//! Every sleep is taken by [`Asleep::sleep`], and the order of its steps is
//! what keeps a wake from being lost:
//!
//! 1. The instruction is completed first. The sleep is what it asked for, and
//!    whatever ends the sleep is delivered after it, as it is after the
//!    instruction on a machine of the guest's own.
//! 2. The processor withdraws its running bit from the table the hardware
//!    delivers the guest's interrupts through. A peer's hardware that finds it
//!    clear exits rather than ringing, and its incomplete delivery wakes this
//!    processor.
//! 3. The guest's controller is looked at, after the withdrawal: a request a
//!    peer's hardware stored while the bit still stood is one this finds.
//! 4. The processor says it is away from its controller, which makes every
//!    request the software path delivers interrupt it.
//! 5. With interrupts masked, the controller is looked at once more — after the
//!    line is armed, for a monitored wait — and the request is made again by
//!    the instruction that unmasks them.
//!
//! # What each sleep is, and what ends it
//!
//! A halt waits for an interrupt the guest would take, a non-maskable
//! interrupt, an `INIT` or an event already owed. A monitored wait waits the
//! same way — taking masked interrupts too where it asked for them as break
//! events — and also ends at a store to its line, at its own timer, at
//! [`idle::BAIL`], and at the processor's first wake, which the architecture
//! lets every such wait end at. A read entering an idle state is woken by any
//! interrupt whatever the guest's flag says, as ACPI has the processor leave
//! one, and ends at the processor's first wake likewise.
//!
//! The guest's `MONITOR` arms [`Monitor`], which is this processor's and
//! shared by both levels: the processor has one monitor whatever runs on it,
//! and a far control transfer — any change of level, or an event delivered —
//! ends it, as it ends the hardware's.

use core::sync::atomic::{AtomicBool, Ordering};

use ::idle::{Breaks, Monitor, Request, Wait, Watch};
use avic::Driver;
use emulate::EmulateError;
use inject::Injected;
use log::{trace, warn};
use memory::{MemoryError, NestedTables};
use partition::{Addressing, Partition};
use svm::{CleanBits, exit::IoAccess, intercept::Intercepts2Flags, permissions::IoWidth};
use vcpu::{BlockId, Flow, Vcpu};
use vlapic::{HostSource, Nomination};

use crate::{
    cpuid::low,
    deliver::Deliver,
    instruction::{self, Completion},
    tpm, usb,
};

/// Intercepts the guest's `MONITOR` and `MWAIT` — and with them `MONITORX`
/// and `MWAITX`, which exit through the same two — so that every one of its
/// waits is answered here until [`intercept`] lets one run.
///
/// The unconditional wait intercept alone: an intercepted `MONITOR` never arms
/// the processor's own monitor, so the conditional one would never be taken.
pub(crate) fn arm(vcpu: &mut Vcpu) {
    let control = vcpu.primary_control_mut();
    control.intercept_2 = control
        .intercept_2
        .with_flags(Intercepts2Flags::MONITOR | Intercepts2Flags::MWAIT);
    vcpu.soil_block(BlockId::Primary, CleanBits::INTERCEPTS);
}

/// Whether the entry being made leaves nothing for the guest to be woken for
/// that only another entry could give it, `driver` delivering its interrupts:
/// its controller nominated nothing, nothing was `injected` ahead of something
/// else, and nothing else is `owed`.
///
/// Never where the hardware delivers: what its own doorbell does to a waiting
/// processor is not relied on.
pub(crate) fn nothing_waits(
    driver: Driver,
    nomination: Nomination,
    injected: Injected,
    owed: bool,
) -> bool {
    driver == Driver::Software
        && nomination.deliverable.is_none()
        && nomination.blocked.is_none()
        && injected == Injected::Nothing
        && !owed
}

/// Selects whether the guest's monitored waits exit, for the entry about to be
/// made of the guest itself.
///
/// `unawaited` is [`nothing_waits`]' answer, and `bounded` whether a deadline
/// bounds the run: without one a long wait would be a processor the crash
/// watchdog hears nothing from. They always exit where the guest's sleeps are
/// time the TPM of the hypervisor's own runs in.
///
/// A wait let run finds the monitor the guest armed without an exit, so the
/// one `monitor` remembers is forgotten: a later wait that exits must not
/// sleep on a line the guest has since stopped watching.
pub(crate) fn intercept(vcpu: &mut Vcpu, monitor: &mut Monitor, unawaited: bool, bounded: bool) {
    let waits = Intercepts2Flags::MONITOR | Intercepts2Flags::MWAIT;
    let runs = unawaited && bounded && !config::vtpm();
    if runs {
        monitor.disarm();
    }
    let control = vcpu.primary_control_mut();
    let selected = if runs {
        control.intercept_2.without_flags(waits)
    } else {
        control.intercept_2.with_flags(waits)
    };
    if selected != control.intercept_2 {
        control.intercept_2 = selected;
        vcpu.soil_block(BlockId::Primary, CleanBits::INTERCEPTS);
    }
}

/// A sleep of the guest's, its instruction completed and the sleep not yet
/// slept.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Asleep {
    /// A halt.
    Halt,
    /// A wait on the line `watch` holds, with the guest's `hints`, until the
    /// timestamp counter reaches `until`, ended by the interrupts `breaks`
    /// names.
    Monitor {
        /// The line, and what it held when it was armed.
        watch: Watch,
        /// The guest's hints.
        hints: u32,
        /// Where the wait's own timer and its bound end it.
        until: u64,
        /// Which interrupts end it.
        breaks: Breaks,
    },
    /// A read of `port`, `width` wide, entering an idle state.
    Port {
        /// The port.
        port: u16,
        /// How wide the read is.
        width: IoWidth,
    },
}

impl Asleep {
    /// Sleeps until the request is over or `wakeable` says the guest that
    /// asked has something to be woken for, by the interrupts each sleep
    /// names — and gives a read the value its port returned.
    pub(crate) fn sleep(self, vcpu: &mut Vcpu, wakeable: impl Fn(&Vcpu, Breaks) -> bool) {
        #[cfg(not(feature = "no-crash"))]
        if let Some(watchdog) = vcpu.watchdog() {
            use vcpu::watchdog::State;
            watchdog.set_state(match self {
                Self::Halt => State::Halt,
                Self::Monitor { .. }
                    if processor::features().contains(processor::Features::MONITORX) =>
                {
                    State::MonitorX
                }
                Self::Monitor { .. } => State::Monitor,
                Self::Port { .. } => State::Port,
            });
        }
        let read = {
            let vcpu = &*vcpu;
            #[cfg(not(feature = "no-crash"))]
            let before_port = || crash::watchdog::record_pre_port(vcpu);
            let (wait, breaks) = match &self {
                Self::Halt => (Wait::halt(), Breaks::Admitted),
                Self::Monitor {
                    watch,
                    hints,
                    until,
                    breaks,
                } => (Wait::monitor(watch, *hints, *until), *breaks),
                Self::Port { port, width } => (Wait::port(*port, *width), Breaks::Any),
            };
            #[cfg(not(feature = "no-crash"))]
            let wait = wait.before_port(&before_port);
            sleep(vcpu, &wait, || wakeable(vcpu, breaks));
            wait.read()
        };
        #[cfg(not(feature = "no-crash"))]
        if let Some(watchdog) = vcpu.watchdog() {
            watchdog.set_state(vcpu::watchdog::State::Exit);
        }
        if let Self::Port { width, .. } = self {
            // A read answered before the processor slept reads what ACPI has
            // every read of an idle state's register return: zeroes.
            let save = vcpu.save_mut();
            save.rax = deposit(save.rax, width, read.unwrap_or(0));
        }
    }
}

/// What answering a monitor's or a wait's instruction left to do.
pub(crate) enum Answered {
    /// Nothing: the guest goes on as `Flow` says.
    Flow(Flow),
    /// The sleep it asked for.
    Sleep(Asleep),
}

/// Answers a `MONITOR` or `MONITORX` of the guest that exited — through the
/// guest's tables `nested`, where that is the guest's guest — by arming
/// `monitor`, `transfers` far control transfers in, on the line the guest's
/// address lands in.
///
/// An address that faults is the fault the instruction raises. One that lands
/// on no line a monitor can watch, or that the guest's tables do not translate
/// for its guest, leaves the monitor disarmed, as the architecture leaves it on
/// memory that is not write-back: the wait that follows completes at once, and
/// the guest's own access to the line, which a waiting loop makes next, is
/// what describes it.
pub(crate) fn monitor(
    vcpu: &mut Vcpu,
    partition: &Partition,
    nested: Option<NestedTables>,
    monitor: &mut Monitor,
    transfers: u64,
    deliver: &mut impl Deliver,
    completed: Completion,
) -> Flow {
    let addressing = Addressing::from_vcpu(vcpu);
    let found =
        partition.with_running_memory(nested, addressing, |guest| emulate::monitor(vcpu, guest));
    let gpa = match found {
        Ok(Some(monitored)) => Some(monitored.gpa),
        Err(EmulateError::Memory(MemoryError::NestedRefused { .. })) => None,
        // Not the instruction the processor exited for: the guest has
        // rewritten it since, and runs what is there now.
        Ok(None) => return Flow::Resume,
        Err(error) => return instruction::failed(vcpu, error, deliver),
    };
    let line = gpa.zip(::idle::line_bytes()).and_then(|(gpa, bytes)| {
        partition.line(nested, gpa, bytes).unwrap_or_else(|error| {
            warn!("exits: the line a monitor names at {gpa:#x} could not be found: {error}");
            None
        })
    });
    monitor.arm(line, transfers);
    completed.apply(vcpu, deliver);
    Flow::Resume
}

/// Answers an `MWAIT` or `MWAITX` of the guest that exited — through the
/// guest's tables `nested`, where that is the guest's guest — on `monitor`,
/// `transfers` far control transfers in.
///
/// The instruction is completed, and the monitor consumed. A monitor that is
/// not armed, or whose line has been stored to, is a wait that completes at
/// once; one given to the TPM of the hypervisor's own for a quantum completes
/// with the quantum. Anything else is the sleep it asked for.
pub(crate) fn wait(
    vcpu: &mut Vcpu,
    partition: &Partition,
    nested: Option<NestedTables>,
    monitor: &mut Monitor,
    transfers: u64,
    deliver: &mut impl Deliver,
    completed: Completion,
) -> Answered {
    let addressing = Addressing::from_vcpu(vcpu);
    let found =
        partition.with_running_memory(nested, addressing, |guest| emulate::waited(vcpu, guest));
    let waited = match found {
        Ok(Some(waited)) => waited,
        // As for a monitor: the guest runs what is there now.
        Ok(None) => return Answered::Flow(Flow::Resume),
        Err(error) => return Answered::Flow(instruction::failed(vcpu, error, deliver)),
    };
    let request = Request::of(
        waited.extended,
        low(vcpu.save().rax),
        low(vcpu.registers().rcx),
        low(vcpu.registers().rbx),
    );
    let now = processor::timestamp();
    completed.apply(vcpu, deliver);
    let Some(watch) = monitor.take(transfers) else {
        return Answered::Flow(Flow::Resume);
    };
    if watch.fired() || tpm::wait(vcpu) {
        return Answered::Flow(Flow::Resume);
    }
    let bail = ::idle::bail_ticks().map(|ticks| now.saturating_add(ticks));
    let timer = request
        .timer
        .map(|ticks| now.saturating_add(u64::from(ticks.get())));
    Answered::Sleep(Asleep::Monitor {
        watch,
        hints: request.hints,
        until: bail.into_iter().chain(timer).min().unwrap_or(u64::MAX),
        breaks: request.breaks,
    })
}

/// The read of a port entering one of the machine's idle states that the
/// guest that exited made, if that is what its exit was: completed, and the
/// sleep it asks for left to take.
///
/// A read of the port alone, and the read the guest made directly: a string
/// read is not how any operating system enters an idle state, and is
/// answered as any other port access is.
pub(crate) fn port(vcpu: &mut Vcpu, deliver: &mut impl Deliver) -> Option<Asleep> {
    let (info, next_rip) = (vcpu.control().exit_info_1, vcpu.control().exit_info_2);
    let access = IoAccess::from_bits(info);
    if !access.is_input() || access.string() {
        return None;
    }
    let width = access.operand_bytes().and_then(IoWidth::from_bytes)?;
    ::idle::machine()?.port(access.port())?;
    instruction::port(vcpu, deliver, next_rip, access.port(), width.bytes());
    Some(Asleep::Port {
        port: access.port(),
        width,
    })
}

/// Sleeps as `wait` asks, in the order the module describes, until the
/// request is over or `wakeable` says there is something to re-enter the
/// guest `vcpu` runs for — giving the TPM of the hypervisor's own and the USB
/// controllers' tick the time in between, in the images that have them.
fn sleep(vcpu: &Vcpu, wait: &Wait<'_>, wakeable: impl Fn() -> bool) {
    let _ = vlapic::avic_absent();
    // An internal timer failure must reach the exit loop's fail-stop check,
    // not leave this processor asleep waiting for the failed timer.
    let over = || vlapic::check_timer().is_err() || wait.over() || wakeable();
    if over() {
        return;
    }
    let _ = vlapic::set_away(true);
    let kept = keep_bound(wait);
    if wait.deadline().is_some() && !wait.bounded() && !kept {
        let _ = vlapic::set_away(false);
        return;
    }
    trace!("exits: the guest sleeps with nothing to take; sleeping in its place");
    // The processor is about to idle in the guest's place, so the preemption
    // backstop must come off: it is there to bound a running guest, not to
    // wake a sleeping one every quantum. The next guest entry sets it again.
    let _ = vlapic::preempt_off();
    usb::halt(vcpu, wait, &over);
    if kept {
        let _ = vlapic::set_host_deadline(HostSource::Wait, None);
        let _ = vlapic::host_deadline_due(HostSource::Wait);
    }
    let _ = vlapic::set_away(false);
}

/// Puts the bound of a monitored wait on this processor's timer where the
/// processor's own wait keeps no time, answering whether it did.
///
/// What a processor without `MWAITX` needs to end the wait at its bound: an
/// interrupt at that moment, which wakes the wait the bound then ends.
fn keep_bound(wait: &Wait<'_>) -> bool {
    let Some(until) = wait.deadline().filter(|_| !wait.bounded()) else {
        return false;
    };
    match vlapic::set_host_deadline(HostSource::Wait, Some(until)) {
        Ok(()) => true,
        Err(error) => {
            if !UNBOUNDED.swap(true, Ordering::Relaxed) {
                warn!(
                    "exits: a monitored wait cannot be bounded on this machine, so it returns \
                     without sleeping: {error}"
                );
            }
            false
        }
    }
}

/// Whether a monitored wait has been found impossible to bound, which is
/// said once.
static UNBOUNDED: AtomicBool = AtomicBool::new(false);

/// `rax` with a port read of `width` deposited in it, as `IN` deposits one:
/// a byte or a word replaces only its own part of the register, and a
/// doubleword is zero-extended over the whole of it.
fn deposit(rax: u64, width: IoWidth, value: u32) -> u64 {
    match width {
        IoWidth::Byte => rax & !0xFF | u64::from(value & 0xFF),
        IoWidth::Word => rax & !0xFFFF | u64::from(value & 0xFFFF),
        IoWidth::Dword => u64::from(value),
    }
}

#[cfg(test)]
mod tests {
    //! How a port read lands in the accumulator, and which entries leave the
    //! guest's waits to it.

    use avic::Driver;
    use descriptors::Vector;
    use inject::Injected;
    use svm::permissions::IoWidth;
    use vlapic::Nomination;

    use super::{deposit, nothing_waits};

    #[test]
    fn waits_run_only_where_software_delivers_and_nothing_is_left_over() {
        let none = Nomination::default();
        let software = Driver::Software;
        assert!(nothing_waits(software, none, Injected::Nothing, false));
        assert!(!nothing_waits(software, none, Injected::Nothing, true));
        assert!(!nothing_waits(
            Driver::Hardware,
            none,
            Injected::Nothing,
            false
        ));
        assert!(!nothing_waits(software, none, Injected::Nmi, false));
        let vector = Some(Vector::new(0x30));
        for held in [
            Nomination {
                deliverable: vector,
                ..none
            },
            Nomination {
                blocked: vector,
                ..none
            },
        ] {
            assert!(!nothing_waits(software, held, Injected::Nothing, false));
        }
    }

    #[test]
    fn a_read_replaces_its_own_width_and_a_doubleword_clears_above_it() {
        let rax = 0x1122_3344_5566_7788;
        assert_eq!(deposit(rax, IoWidth::Byte, 0xAB), 0x1122_3344_5566_77AB);
        assert_eq!(deposit(rax, IoWidth::Word, 0xABCD), 0x1122_3344_5566_ABCD);
        assert_eq!(deposit(rax, IoWidth::Dword, 0xABCD_EF01), 0xABCD_EF01);
        assert_eq!(deposit(rax, IoWidth::Byte, 0x1FF), 0x1122_3344_5566_77FF);
    }
}
