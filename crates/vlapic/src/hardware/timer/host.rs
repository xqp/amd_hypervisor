//! Appointments of the host's own, kept on the timer the guest is given.
//!
//! A processor has one timer and the guest has it. What the host needs of it
//! now and then — to be interrupted at a moment of its own choosing — is had
//! by taking the timer over for as long as the host has such a moment: the
//! guest's timer goes on in [`Software`], the real one counts towards
//! whichever comes first of the host's moment and the guest's next expiry,
//! and an expiry of either arrives on a vector of the host's.
//!
//! Until the host first has a moment, nothing here runs: the guest's timer is
//! the real timer exactly as this crate has always given it, and the one thing
//! every reach of it asks first is a flag that says so.
//!
//! # Kept for good once guest runs are bounded
//!
//! Taking and giving back are a score of uncached register accesses between
//! them, each of which is an exit of its own on a virtualized machine. A bound
//! on every guest run is a moment set at nearly every entry and taken off at
//! every sleep, so giving the timer back whenever there was no moment would
//! spend that on each sleep of the guest's. From the first [`preempt`] on, the
//! host therefore keeps the timer, and without a moment of its own it counts
//! towards the guest's next expiry alone.
//!
//! For the same reason the real timer is not moved to a *later* moment while
//! the guest runs: an expiry that comes early finds nothing due and arms for
//! what is, which costs one exit at most, where moving it would cost every
//! change of a deadline. Only [`preempt_off`] arms it exactly, because an early
//! expiry there would wake a processor that is about to sleep.
//!
//! # Taking and giving back
//!
//! Taking reads what the real timer holds for the guest and gives it the
//! host's vector; giving back programs it again from the guest's registers and
//! restarts what the software timer had left — a deadline as it stands, a
//! one-shot from what is left of it, and a periodic count only at one of its
//! expiries, from a whole period, which is where restarting it keeps its phase.
//! A guest expiry the real timer raised just before it was taken arrives on the
//! guest's own vector, the way all of them do; one of the host's raised just
//! before the timer was given back arrives on the host's vector, and is
//! recognised by having been seen waiting when the timer stopped.
//!
//! # Only this processor, only with its interrupts masked
//!
//! The state is per processor and only that processor reaches it, either from
//! code that has masked its interrupts or from the handler of the host's
//! vector, which runs with them masked. So the lock it is kept behind is never
//! contended; it is there so that the type says what the masking guarantees.
//! The flag read without it is set only by [`set_host_deadline`], which no
//! interrupt handler calls, and an interrupt can only clear it — the handler
//! giving the timer back — so a reach that finds it clear may use the real
//! timer without masking anything.

use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};

use apic::{ApicError, Divisor, LocalApic, TimerMode as HardwareMode};
use clock::{Frequency, Kind};
use descriptors::{Disposition, Interrupt, Vector};
use log::{trace, warn};
use spin::{Mutex, Once};
use x86_64::instructions::interrupts;

#[cfg(not(feature = "no-crash"))]
use crate::trace::{Event, Kind as TraceKind, Outcome, Sticky};
use crate::{
    VlapicError,
    hardware::{
        sources::{self, Refusal},
        timer::{
            appointments::{Appointments, HostSource},
            armed,
            clamp::Physical,
            divisor, hardware_mode,
            software::{Captured, Counting, Expiry, Plan, Rates, Restart, Software, plan},
        },
    },
    machine::{current, diagnostics::Report},
    registers::{Accepted, Vlapic, icr::Trigger, lvt::Entry},
};

/// Puts a deadline of `source`'s on this processor's timer, or takes it off
/// again.
///
/// `deadline` is a moment on the physical timestamp counter. Once it has
/// passed, [`host_deadline_due`] says so to `source` — the interrupt that marks
/// it is the host's and reaches no guest — and the deadline is gone; another
/// is set by calling this again. `None` takes an unexpired one off. The
/// deadlines of the other sources are not touched, and the timer counts
/// towards the first of them all. The guest's timer is unaffected either way:
/// while a deadline is set it is counted in software and answered from there,
/// and it is given back to the real timer when the last deadline passes or is
/// taken off.
///
/// Not to be called from an interrupt handler, which may have interrupted a
/// reach of the real timer this would take over.
///
/// # Errors
///
/// [`VlapicError::NotInstalled`] before [`crate::install`],
/// [`VlapicError::NoLapic`] on a processor with no controller,
/// [`VlapicError::NoHostDeadline`] where the image claimed no vector for
/// these deadlines or the rates they are counted at are not known, or
/// [`VlapicError::Apic`] if the real timer could not be taken.
pub fn set_host_deadline(source: HostSource, deadline: Option<u64>) -> Result<(), VlapicError> {
    appoint(source, deadline, Moved::Changed)
}

/// Sets or takes off `source`'s deadline as [`set_host_deadline`] does, and
/// brings the real timer into step as `moved` asks.
///
/// # Errors
///
/// As [`set_host_deadline`].
fn appoint(source: HostSource, deadline: Option<u64>, moved: Moved) -> Result<(), VlapicError> {
    let vlapic = current()?;
    vlapic.host_timer().check()?;
    let local = apic::local()?;
    let host = vlapic.host_timer();
    interrupts::without_interrupts(|| {
        let mut kept = host.kept.lock();
        #[cfg(not(feature = "no-crash"))]
        let old = kept
            .as_ref()
            .and_then(|held| held.deadlines.watchdog_deadline(source));
        #[cfg(not(feature = "no-crash"))]
        let due_before = host.due.load(Ordering::Acquire);
        let now = processor::timestamp();
        match (kept.as_mut(), deadline) {
            (None, None) => return Ok(()),
            (None, Some(_)) => {
                *kept = Some(take(vlapic, local, now).inspect_err(|error| {
                    if matches!(error, VlapicError::Apic(_)) {
                        failed(vlapic);
                    }
                })?);
                host.held.store(true, Ordering::Release);
            }
            (Some(_), _) => {}
        }
        if let Some(held) = kept.as_mut() {
            passed(vlapic, held.deadlines.set(source, deadline, now));
            held.waiting = false;
            held.resident |= source == HostSource::Preempt && deadline.is_some();
        }
        if deadline.is_some() {
            vlapic.diagnostics().host_armed();
        }
        let result = settle(vlapic, local, &mut kept, now, moved);
        #[cfg(not(feature = "no-crash"))]
        vlapic.record(
            Event::new(
                TraceKind::TimerSources,
                [
                    Some(source as u64),
                    old,
                    deadline,
                    Some(u64::from(due_before)),
                    Some(u64::from(host.due.load(Ordering::Acquire))),
                    kept.as_ref().and_then(|held| held.guest.next(held.rates)),
                    kept.as_ref().and_then(|held| held.armed),
                    Some(u64::from(host.held())),
                ],
            )
            .retain(Sticky::TimerOwnership),
        );
        result?;
        Ok(())
    })
}

/// Refuses guest entry after an internal timer-programming failure.
///
/// A valid guest write must not become a guest fault because the host failed
/// to program its timer. The failure stays latched until the machine stops.
///
/// # Errors
///
/// The controller lookup error, or [`VlapicError::TimerFailed`] after a
/// programming failure.
pub fn check_timer() -> Result<(), VlapicError> {
    current()?.host_timer().check()
}

/// Keeps an internal programming failure visible even in a quiet image.
pub(super) fn failed(vlapic: &Vlapic) {
    vlapic.host_timer().failed.store(true, Ordering::Release);
}

/// Whether `source`'s deadline on this processor has passed since this was
/// last asked of it, forgetting that it has.
///
/// The other sources' deadlines are not forgotten.
#[must_use]
pub fn host_deadline_due(source: HostSource) -> bool {
    current().is_ok_and(|vlapic| {
        vlapic
            .host_timer()
            .due
            .fetch_and(!source.bit(), Ordering::AcqRel)
            & source.bit()
            != 0
    })
}

/// Keeps a deadline of [`HostSource::External`]'s on this processor's timer
/// for as long as `waiting` says an interrupt the legacy pin brought in is
/// held back by the guest's interrupt flag, and takes it off once nothing is.
///
/// Such an interrupt is injected, because the hardware delivers only out of
/// the register page and that page has no place for it; but while the hardware
/// drives the controller the processor ignores the interrupt window the
/// software path would arm instead, and the guest sets its flag without an
/// exit. So nothing would make this processor look at the interrupt again
/// until something unrelated made it exit. The deadline does, a short while
/// later, and is renewed for as long as the interrupt waits — which costs an
/// exit per period only while the guest runs with its flag clear and a legacy
/// interrupt pending. Asked again with `waiting` clear once, to take the
/// deadline off, and not at all after that.
///
/// # Errors
///
/// As [`set_host_deadline`]. The caller then has only the exits it would have
/// had anyway.
pub fn retry_external(waiting: bool) -> Result<(), VlapicError> {
    let vlapic = current()?;
    let host = vlapic.host_timer();
    let armed = host.retrying.load(Ordering::Relaxed);
    if !waiting && !armed {
        return Ok(());
    }
    let bit = HostSource::External.bit();
    // A deadline that has passed is gone; one that has not is still counting
    // towards the retry this needs, or is one to take off.
    if armed && host.due.load(Ordering::Acquire) & bit == 0 {
        if !waiting {
            set_host_deadline(HostSource::External, None)?;
            host.retrying.store(false, Ordering::Relaxed);
        }
        return Ok(());
    }
    host.due.fetch_and(!bit, Ordering::AcqRel);
    host.retrying.store(false, Ordering::Relaxed);
    if waiting {
        let rates = rates(vlapic).ok_or(VlapicError::NoHostDeadline)?;
        let deadline =
            processor::timestamp().saturating_add(rates.timestamp.ticks_ceil(EXTERNAL_RETRY_NANOS));
        set_host_deadline(HostSource::External, Some(deadline))?;
        host.retrying.store(true, Ordering::Relaxed);
    }
    Ok(())
}

/// How long after an interrupt the legacy pin brought in was found held back
/// it is looked at again.
///
/// Short against the periods the legacy timer runs at, which is what such an
/// interrupt nearly always is, and long against an exit, so that a guest
/// spending a while with its flag clear pays a few exits for it rather than a
/// storm.
const EXTERNAL_RETRY_NANOS: u64 = 50_000;

/// Keeps a deadline of [`HostSource::Preempt`]'s on this processor's timer so
/// that no single guest run outlasts the preemption quantum.
///
/// A guest that neither halts nor programs a timer of its own gives the exit
/// loop no exit to regain the processor on, and a physical interrupt the host
/// has nothing pending to raise never comes. Without this such a guest — a
/// compute- or spin-bound one, or a guest's guest left running one — holds the
/// processor until the crash watchdog stops the machine. The deadline below is
/// the backstop: once it passes the host's own vector is raised, the guest
/// exits, and the exit loop renews the deadline for the next run.
///
/// Called at every guest entry, it costs a programming of the timer only when
/// no deadline of its own is still counting: a deadline already set and not yet
/// fired is left as it stands, so an entry after an ordinary exit pays nothing.
///
/// # Errors
///
/// As [`set_host_deadline`]. The caller then has only the exits it would have
/// had anyway, so a guest run is not bounded until the next entry that programs
/// the deadline succeeds.
pub fn preempt() -> Result<(), VlapicError> {
    let vlapic = current()?;
    let host = vlapic.host_timer();
    let bit = HostSource::Preempt.bit();
    // A deadline that has not fired is still counting towards the next
    // preemption; leave it, so an entry after an ordinary exit costs nothing.
    if host.preempting.load(Ordering::Relaxed) && host.due.load(Ordering::Acquire) & bit == 0 {
        return Ok(());
    }
    host.due.fetch_and(!bit, Ordering::AcqRel);
    host.preempting.store(false, Ordering::Relaxed);
    let rates = rates(vlapic).ok_or(VlapicError::NoHostDeadline)?;
    let deadline =
        processor::timestamp().saturating_add(rates.timestamp.ticks_ceil(PREEMPT_QUANTUM_NANOS));
    set_host_deadline(HostSource::Preempt, Some(deadline))?;
    host.preempting.store(true, Ordering::Relaxed);
    Ok(())
}

/// Takes the [`HostSource::Preempt`] deadline off this processor's timer where
/// one is set, for while no guest runs here.
///
/// Called where the processor leaves its guest for a while — a run that ends,
/// or a sleep taken in the guest's place — so that the backstop does not wake
/// an idle processor every quantum. The next guest entry sets it again. The
/// real timer is left armed for exactly the first moment anything still needs,
/// so this comes after every other deadline the sleep sets.
///
/// # Errors
///
/// As [`set_host_deadline`]; a deadline left on only costs the spurious exits
/// it was there to avoid.
pub fn preempt_off() -> Result<(), VlapicError> {
    let vlapic = current()?;
    let host = vlapic.host_timer();
    if !host.preempting.load(Ordering::Relaxed) {
        return Ok(());
    }
    host.due
        .fetch_and(!HostSource::Preempt.bit(), Ordering::AcqRel);
    appoint(HostSource::Preempt, None, Moved::Resting)?;
    host.preempting.store(false, Ordering::Relaxed);
    Ok(())
}

/// How long one guest run may last before the host's timer pulls the processor
/// back into the exit loop.
///
/// Long against an exit and against the periods an operating system schedules
/// its own timer at, so a well-behaved guest never meets it and pays nothing;
/// short against the crash watchdog's patience, so a guest that would meet it
/// is preempted long before the watchdog would stop the machine.
const PREEMPT_QUANTUM_NANOS: u64 = 10_000_000;

/// Claims the vector the host's deadlines arrive on.
///
/// Once, before anything can arm the timer with it. In the top priority
/// class, among the host's own interprocessor interrupts, for the reason they
/// are there: an acknowledgement a guest's interrupt is still owed holds off
/// everything of its own class and below, and the host's deadline must not
/// wait on the guest.
///
/// # Errors
///
/// Whatever claiming refused, which is a vector none of that class is free.
pub(crate) fn claim() -> Result<(), VlapicError> {
    let vector = descriptors::claim(ipi::FIRST, ipi::LAST, expired)?;
    VECTOR.call_once(|| vector);
    Ok(())
}

/// Runs `operation` on whatever is keeping this processor's guest timer: the
/// real timer, or the software one while a deadline of the host's holds the
/// real one.
///
/// In the second case the software timer has its expiries taken up to the
/// moment of the operation first, and the real one is brought into step with
/// whatever the operation changed afterwards.
///
/// # Errors
///
/// Whatever reaching this processor's controller refused.
pub(super) fn keeping<T>(
    vlapic: &Vlapic,
    operation: impl FnOnce(&Keeper<'_>) -> T,
) -> Result<T, ApicError> {
    let local = apic::local()?;
    let host = vlapic.host_timer();
    if !host.held() {
        return Ok(operation(&Keeper::Real(local.timer())));
    }
    interrupts::without_interrupts(|| {
        let mut kept = host.kept.lock();
        let Some(held) = kept.as_ref() else {
            // Given back between the flag and the masking.
            drop(kept);
            return Ok(operation(&Keeper::Real(local.timer())));
        };
        let now = processor::timestamp();
        let expired = take_expiry(vlapic, &held.guest, now, held.rates);
        let answer = operation(&Keeper::Software(Counting {
            timer: &held.guest,
            now,
            rates: held.rates,
        }));
        settle(
            vlapic,
            local,
            &mut kept,
            now,
            if expired {
                Moved::Expired
            } else {
                Moved::Changed
            },
        )?;
        Ok(answer)
    })
    .inspect_err(|error| {
        #[cfg(not(feature = "no-crash"))]
        super::record::failure(vlapic, *error);
        #[cfg(feature = "no-crash")]
        let _ = error;
    })
}

/// Whatever is keeping the guest's timer, for one operation.
pub(super) enum Keeper<'a> {
    /// The real timer, which is the guest's.
    Real(apic::Timer),
    /// The software timer, while the real one is the host's.
    Software(Counting<'a>),
}

impl Keeper<'_> {
    /// Stops the timer and stops it delivering.
    pub(super) fn disarm(&self) {
        match self {
            Self::Real(timer) => timer.disarm(),
            Self::Software(counting) => counting.timer.disarm(),
        }
    }

    /// The deadline the timer is counting towards, or zero.
    ///
    /// # Errors
    ///
    /// Whatever the real controller refused.
    pub(super) fn deadline(&self) -> Result<u64, ApicError> {
        match self {
            Self::Real(timer) => timer.deadline(),
            Self::Software(counting) => Ok(counting.timer.deadline()),
        }
    }

    /// Arms the deadline.
    ///
    /// # Errors
    ///
    /// Whatever the timer refused, as [`apic::Timer::set_deadline`].
    pub(super) fn set_deadline(&self, deadline: u64) -> Result<(), ApicError> {
        match self {
            Self::Real(timer) => timer.set_deadline(deadline),
            Self::Software(counting) => counting.timer.set_deadline(deadline),
        }
    }
}

impl Physical for Keeper<'_> {
    fn remaining(&self) -> u32 {
        match self {
            Self::Real(timer) => timer.remaining(),
            Self::Software(counting) => counting.remaining(),
        }
    }

    fn initial(&self) -> u32 {
        match self {
            Self::Real(timer) => timer.initial(),
            Self::Software(counting) => counting.initial(),
        }
    }

    fn configure(
        &self,
        delivery: Option<Vector>,
        mode: HardwareMode,
        divisor: Divisor,
    ) -> Result<(), ApicError> {
        match self {
            Self::Real(timer) => timer.configure(delivery, mode, divisor),
            Self::Software(counting) => counting.configure(delivery, mode, divisor),
        }
    }

    fn reload(&self, count: u32) -> Result<(), ApicError> {
        match self {
            Self::Real(timer) => timer.reload(count),
            Self::Software(counting) => counting.reload(count),
        }
    }

    fn exclusively<T>(&self, sequence: impl FnOnce() -> T) -> T {
        match self {
            Self::Real(timer) => Physical::exclusively(timer, sequence),
            Self::Software(counting) => counting.exclusively(sequence),
        }
    }
}

/// One processor's share of the host's deadlines.
#[derive(Debug)]
pub(crate) struct HostTimer {
    /// Whether the real timer is the host's, which is whether `kept` holds
    /// anything; readable without the lock, for the reach that finds it clear.
    held: AtomicBool,
    /// The sources whose deadline has passed and who have not asked about it
    /// yet, a bit each.
    due: AtomicU8,
    /// Whether one more arrival on the host's vector is the host's although
    /// the timer has been given back: it was raised before the real timer
    /// stopped.
    stray: AtomicBool,
    /// Whether [`retry_external`] has a deadline set that has not been taken
    /// off. Only this processor reads or writes it.
    retrying: AtomicBool,
    /// Whether [`preempt`] has a deadline set that has not been taken off or
    /// fired. Only this processor reads or writes it.
    preempting: AtomicBool,
    /// A programming failure that forbids further guest entry.
    failed: AtomicBool,
    /// The deadline and the guest's timer, while the real timer is the host's.
    kept: Mutex<Option<Held>>,
}

impl HostTimer {
    /// No deadline, and the real timer the guest's.
    pub(crate) const fn new() -> Self {
        Self {
            held: AtomicBool::new(false),
            due: AtomicU8::new(0),
            stray: AtomicBool::new(false),
            retrying: AtomicBool::new(false),
            preempting: AtomicBool::new(false),
            failed: AtomicBool::new(false),
            kept: Mutex::new(None),
        }
    }

    /// Whether the real timer is the host's.
    fn held(&self) -> bool {
        self.held.load(Ordering::Acquire)
    }

    /// The ownership flag alone, without acquiring the timer-state mutex.
    #[cfg(not(feature = "no-crash"))]
    pub(super) fn owned(&self) -> bool {
        self.held()
    }

    /// A failed timer cannot be certified by a later unrelated operation.
    fn check(&self) -> Result<(), VlapicError> {
        if self.failed.load(Ordering::Acquire) {
            Err(VlapicError::TimerFailed)
        } else {
            Ok(())
        }
    }

    /// Consumes an old arrival's entitlement even after a new takeover.
    fn claims_arrival(&self) -> bool {
        let stray = self.stray.swap(false, Ordering::AcqRel);
        self.held() || stray
    }

    /// Reads deadlines if their lock is free, never waiting on interrupted
    /// code.
    #[cfg(not(feature = "no-crash"))]
    pub(crate) fn watchdog(&self) -> WatchdogTimer {
        WatchdogTimer {
            held: self.held.load(Ordering::Acquire),
            due: self.due.load(Ordering::Acquire),
            stray: self.stray.load(Ordering::Acquire),
            failed: self.failed.load(Ordering::Acquire),
            vector: VECTOR.get().copied(),
            deadlines: self.kept.try_lock().map(|kept| {
                let held = kept.as_ref();
                let sampled_at = processor::timestamp();
                let guest = held.map(|held| held.guest.recorded(sampled_at, held.rates));
                WatchdogDeadlines {
                    host: HostSource::ALL.map(|source| {
                        (
                            source,
                            held.and_then(|held| held.deadlines.watchdog_deadline(source)),
                        )
                    }),
                    guest_next: held.and_then(|held| held.guest.next(held.rates)),
                    armed: held.and_then(|held| held.armed),
                    sampled_at,
                    guest_origin: guest.as_ref().and_then(|guest| guest.origin),
                    guest_initial: guest.as_ref().map(|guest| guest.initial),
                    guest_remaining: guest.as_ref().map(|guest| guest.remaining),
                    guest_deadline: guest.as_ref().map(|guest| guest.deadline),
                    waiting: held.is_some_and(|held| held.waiting),
                }
            }),
        }
    }
}

/// An NMI-safe view of the host's timer ownership and deadlines.
#[cfg(not(feature = "no-crash"))]
#[derive(Clone, Copy, Debug)]
pub struct WatchdogTimer {
    /// Whether the host owns the physical timer.
    pub held: bool,
    /// Expired host sources that have not consumed their notifications.
    pub due: u8,
    /// A pending host-vector arrival still belongs to an earlier ownership.
    pub stray: bool,
    /// A latched backend failure forbids guest re-entry.
    pub failed: bool,
    /// The physical vector claimed for host timer appointments, if installed.
    pub vector: Option<Vector>,
    /// The deadlines, or none if their lock was busy at the observation.
    pub deadlines: Option<WatchdogDeadlines>,
}

/// Deadlines read while a non-blocking attempt held their existing lock.
#[cfg(not(feature = "no-crash"))]
#[derive(Clone, Copy, Debug)]
pub struct WatchdogDeadlines {
    /// Each source's outstanding deadline, in physical TSC units.
    pub host: [(HostSource, Option<u64>); HostSource::ALL.len()],
    /// The emulated guest timer's next expiry while the host owns the timer.
    pub guest_next: Option<u64>,
    /// When the physical timer was armed to fire.
    pub armed: Option<u64>,
    /// Physical TSC of the private-state observation under the existing lock.
    pub sampled_at: u64,
    /// Private software count origin while held, not the guest's initial
    /// shadow.
    pub guest_origin: Option<u64>,
    /// Private captured/emulated initial count; unavailable outside ownership.
    pub guest_initial: Option<u32>,
    /// Private remaining count at `sampled_at`; unavailable outside ownership.
    pub guest_remaining: Option<u32>,
    /// Private physical-domain deadline; unavailable outside ownership.
    pub guest_deadline: Option<u64>,
    /// Waiting for a periodic boundary before restoring the guest timer.
    pub waiting: bool,
}

/// What is kept while the real timer is the host's.
#[derive(Debug)]
struct Held {
    /// The host's deadlines, each until it passes or is taken off.
    deadlines: Appointments,
    /// The guest's timer.
    guest: Software,
    /// The rates the guest's timer is counted at, known when it was taken.
    rates: Rates,
    /// The moment the real timer was last armed for.
    armed: Option<u64>,
    /// Whether it was armed for a periodic expiry of the guest's, to give the
    /// timer back there.
    waiting: bool,
    /// Whether the host keeps the timer even while it has no deadline, which
    /// it does from the first bound on a guest run.
    resident: bool,
}

/// What has happened since the real timer was last armed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Moved {
    /// Something changed what it should be armed for.
    Changed,
    /// As that, and the processor is about to sleep, so an expiry before the
    /// first moment anything needs would wake it for nothing.
    Resting,
    /// As that, and the guest's timer expired.
    Expired,
    /// It ran out.
    Fired,
}

/// The vector the host's deadlines arrive on, in an image that claimed one.
static VECTOR: Once<Vector> = Once::new();

/// Takes the real timer over from the guest at `now`.
///
/// Read, then given the host's vector, with nothing between: an expiry that
/// hardware raises in the gap is delivered on the guest's vector and is also
/// found due by the software timer, which is one interrupt twice — where the
/// other order, a timer stopped before it is read, would lose one the guest
/// could be waiting on. Once the vector is the host's, an expiry of the
/// guest's count arrives on it, and the software timer delivers it.
///
/// Configuring is checked before anything is written, so a refusal leaves the
/// guest's timer exactly as it was. Nothing is started: whoever took the
/// timer arms it next.
///
/// # Errors
///
/// [`VlapicError::NoHostDeadline`] without a vector or without the rates, or
/// [`VlapicError::Apic`] if the real timer refused its new configuration.
fn take(vlapic: &Vlapic, local: LocalApic, now: u64) -> Result<Held, VlapicError> {
    let vector = *VECTOR.get().ok_or(VlapicError::NoHostDeadline)?;
    let rates = rates(vlapic).ok_or(VlapicError::NoHostDeadline)?;
    let timer = local.timer();
    let captured = if let Some(mode) = hardware_mode(vlapic) {
        Some(Captured {
            mode,
            delivery: armed(vlapic),
            divisor: divisor(vlapic),
            initial: timer.initial(),
            remaining: timer.remaining(),
            deadline: if mode == HardwareMode::Deadline {
                timer.deadline()?
            } else {
                0
            },
        })
    } else {
        None
    };
    let guest = captured.map_or_else(Software::stopped, |state| {
        Software::captured(state, now, rates)
    });
    timer.configure(Some(vector), HardwareMode::OneShot, Divisor::By1)?;
    #[cfg(not(feature = "no-crash"))]
    vlapic.record(
        Event::new(
            TraceKind::TimerOwnership,
            [
                None,
                captured
                    .filter(|state| state.mode == HardwareMode::Deadline)
                    .map(|state| state.deadline),
                guest.next(rates),
                Some(u64::from(vlapic.host_timer().held())),
                captured.map(|state| u64::from(state.initial)),
                captured.map(|state| u64::from(state.remaining)),
                Some(u64::from(vlapic.lvt(Entry::Timer).into_bits())),
                Some(u64::from(vlapic.timer_divide())),
            ],
        )
        .retain(Sticky::TimerOwnership),
    );
    trace!(
        "vlapic: {} took its timer for a deadline of the host's",
        vlapic.index()
    );
    Ok(Held {
        deadlines: Appointments::default(),
        guest,
        rates,
        armed: None,
        waiting: false,
        resident: false,
    })
}

/// Brings the real timer into step with what is kept, at `now`.
///
/// Takes the guest's expiries, notes the host's deadline if it has passed,
/// and then either arms the real timer for the next moment either of them
/// needs or gives the guest's timer back.
fn settle(
    vlapic: &Vlapic,
    local: LocalApic,
    kept: &mut Option<Held>,
    now: u64,
    moved: Moved,
) -> Result<(), ApicError> {
    let Some(held) = kept.as_mut() else {
        return Ok(());
    };
    let expired = take_expiry(vlapic, &held.guest, now, held.rates) || moved == Moved::Expired;
    passed(vlapic, held.deadlines.pass(now));
    let deadline = held.deadlines.earliest();
    match plan(
        deadline,
        &held.guest,
        now,
        held.rates,
        held.waiting && expired,
        held.resident,
    ) {
        Plan::Arm(at) => {
            held.waiting = deadline.is_none();
            if rearms(held.armed, at, moved) {
                let count = held.rates.countdown(at.saturating_sub(now));
                let result = arm(&local.timer(), &mut held.armed, at, count);
                #[cfg(not(feature = "no-crash"))]
                vlapic.record(
                    Event::new(
                        TraceKind::TimerArm,
                        [
                            Some(at),
                            Some(u64::from(count)),
                            Some(if result.is_ok() {
                                Outcome::Success
                            } else {
                                Outcome::Failed
                            } as u64),
                            VECTOR.get().map(|vector| u64::from(vector.number())),
                            Some(u64::from(Divisor::By1.bits())),
                            held.guest.next(held.rates),
                            deadline,
                            Some(1),
                        ],
                    )
                    .retain(if result.is_ok() {
                        Sticky::TimerProgram
                    } else {
                        Sticky::TimerFailure
                    }),
                );
                result.inspect_err(|error| {
                    failed(vlapic);
                    #[cfg(not(feature = "no-crash"))]
                    super::record::failure(vlapic, *error);
                    if vlapic.diagnostics().say(Report::HostDeadline) {
                        warn!(
                            "vlapic: {} could not arm its host timer; guest entry is forbidden: \
                             {error}",
                            vlapic.index()
                        );
                    }
                })?;
            }
        }
        // Stopped only ahead of a sleep: an expiry nothing is due at costs a
        // running guest one exit, and leaves the timer stopped by itself.
        Plan::Rest => {
            held.waiting = false;
            let stops = moved == Moved::Resting && held.armed.is_some();
            if stops || moved == Moved::Fired {
                held.armed = None;
            }
            if stops {
                local.timer().reload(0).inspect_err(|_| failed(vlapic))?;
            }
        }
        Plan::Release(restart) => {
            // Restoration reaches physical hardware directly. Keep the only
            // remaining guest countdown until every programming step succeeds.
            held.armed = None;
            let restored = restore(vlapic, local, restart).inspect_err(|error| {
                failed(vlapic);
                #[cfg(not(feature = "no-crash"))]
                super::record::failure(vlapic, *error);
                sources::refused(vlapic, Entry::Timer, Refusal::Hardware(*error));
            });
            finish_release(kept, vlapic.host_timer(), restored)?;
        }
    }
    Ok(())
}

/// Whether the real timer, last armed for `armed`, has to be armed again to
/// count towards `at`.
///
/// Always once it has run out, and never for the moment it is already counting
/// towards, which would be an uncached write for nothing. One armed for an
/// earlier moment is left alone too unless the processor is about to sleep: it
/// is armed for the right one when it runs out.
fn rearms(armed: Option<u64>, at: u64, moved: Moved) -> bool {
    match moved {
        Moved::Fired => true,
        Moved::Resting => armed != Some(at),
        Moved::Changed | Moved::Expired => armed.is_none_or(|armed| at < armed),
    }
}

/// Gives up the saved countdown only after all physical restore steps succeed.
fn finish_release(
    kept: &mut Option<Held>,
    host: &HostTimer,
    restored: Result<(), ApicError>,
) -> Result<(), ApicError> {
    restored?;
    *kept = None;
    host.held.store(false, Ordering::Release);
    Ok(())
}

/// Publishes earned host notifications before a caller can replace them.
fn passed(vlapic: &Vlapic, sources: u8) {
    if sources != 0 {
        vlapic.host_timer().due.fetch_or(sources, Ordering::Release);
        vlapic.diagnostics().host_passed();
    }
}

/// Takes whatever expiry of the guest's has fallen due by `now`, requests its
/// vector if it delivers one, and answers whether there was one.
fn take_expiry(vlapic: &Vlapic, guest: &Software, now: u64, rates: Rates) -> bool {
    #[cfg(not(feature = "no-crash"))]
    let before = guest.recorded(now, rates);
    match guest.catch_up(now, rates) {
        None => false,
        Some(Expiry::Masked) => {
            #[cfg(not(feature = "no-crash"))]
            vlapic.record(
                Event::new(
                    TraceKind::TimerExpiry,
                    [
                        None,
                        Some(Outcome::Skipped as u64),
                        None,
                        None,
                        before.origin,
                        Some(u64::from(before.initial)),
                        Some(before.deadline),
                        Some(1),
                    ],
                )
                .retain(Sticky::TimerExpiry),
            );
            true
        }
        Some(Expiry::Delivers(vector)) => {
            #[cfg(not(feature = "no-crash"))]
            let requested = vlapic.request_slot(usize::from(vector.number()) / u32::BITS as usize);
            let accepted = deliver(vlapic, vector);
            #[cfg(not(feature = "no-crash"))]
            vlapic.record(
                Event::new(
                    TraceKind::TimerExpiry,
                    [
                        Some(u64::from(vector.number())),
                        Some(Outcome::accepted(accepted) as u64),
                        requested.map(u64::from),
                        vlapic
                            .request_slot(usize::from(vector.number()) / u32::BITS as usize)
                            .map(u64::from),
                        before.origin,
                        Some(u64::from(before.initial)),
                        Some(before.deadline),
                        Some(0),
                    ],
                )
                .retain(Sticky::TimerExpiry),
            );
            #[cfg(feature = "no-crash")]
            let _ = accepted;
            true
        }
    }
}

/// Gives the guest the interrupt its timer delivers, as an arrival from the
/// real timer would have been given: requested, edge triggered, and owing
/// real hardware nothing.
fn deliver(vlapic: &Vlapic, vector: Vector) -> Accepted {
    let accepted = vlapic.accept(vector, Trigger::Edge);
    match accepted {
        Accepted::Requested | Accepted::Coalesced => {}
        Accepted::Resetting => vlapic.diagnostics().dropped(),
        declined @ (Accepted::Illegal | Accepted::Refused) => {
            vlapic.diagnostics().declined();
            trace!(
                "vlapic: {}'s timer expired on {vector}, which its controller did not take: \
                 {declined:?}",
                vlapic.index()
            );
        }
    }
    accepted
}

/// Starts the real timer counting `count` undivided ticks towards the host's
/// vector.
///
/// It was configured for that when it was taken and nothing has configured it
/// since, so this is the one write that starts it.
fn arm(
    timer: &impl Physical,
    armed: &mut Option<u64>,
    at: u64,
    count: u32,
) -> Result<(), ApicError> {
    *armed = None;
    timer.reload(count)?;
    *armed = Some(at);
    Ok(())
}

/// Gives the real timer back to the guest, restarted as `restart` says.
///
/// The real timer is stopped first, and whether an expiry of the host's was
/// raised before it stopped is read before anything else is put on it: that
/// arrival is still on its way, and is the host's.
fn restore(vlapic: &Vlapic, local: LocalApic, restart: Restart) -> Result<(), ApicError> {
    let timer = local.timer();
    timer.disarm();
    if let Some(vector) = VECTOR.get()
        && local.requested(*vector)
    {
        vlapic.host_timer().stray.store(true, Ordering::Release);
    }
    // The physical timer has stopped, so configuring cannot restart a short
    // periodic count. The saved restart already includes the periodic floor.
    // Do not call `reprogram`: ownership must remain held during restoration.
    let result = (|| {
        if let Some(mode) = hardware_mode(vlapic) {
            timer.configure(armed(vlapic), mode, divisor(vlapic))?;
        }
        match restart {
            Restart::Stopped => Ok(()),
            Restart::Count(count) => timer.reload(count),
            Restart::Deadline(deadline) => timer.set_deadline(deadline),
        }
    })();
    #[cfg(not(feature = "no-crash"))]
    {
        use super::record::Restoration;
        let (kind, count, deadline) = match restart {
            Restart::Stopped => (Restoration::Stopped, None, None),
            Restart::Count(count) => (Restoration::Count, Some(u64::from(count)), None),
            Restart::Deadline(at) => (Restoration::Deadline, None, Some(at)),
        };
        vlapic.record(
            Event::new(
                TraceKind::TimerRestore,
                [
                    Some(kind as u64),
                    count,
                    deadline,
                    Some(if result.is_ok() {
                        Outcome::Success
                    } else {
                        Outcome::Failed
                    } as u64),
                    Some(u64::from(vlapic.lvt(Entry::Timer).into_bits())),
                    Some(u64::from(vlapic.timer_divide())),
                    Some(u64::from(timer.initial())),
                    Some(u64::from(vlapic.host_timer().stray.load(Ordering::Acquire))),
                ],
            )
            .retain(if result.is_ok() {
                Sticky::TimerOwnership
            } else {
                Sticky::TimerFailure
            }),
        );
    }
    result?;
    trace!(
        "vlapic: {} gave its timer back to its guest, {restart:?}",
        vlapic.index()
    );
    Ok(())
}

/// The rates a guest's timer is counted at in software, where both are known:
/// the timer's own, measured when the processor's controller was set up, and
/// the timestamp counter's, which is the timebase's where the timebase is that
/// counter.
fn rates(vlapic: &Vlapic) -> Option<Rates> {
    let source = clock::source().filter(|source| source.kind() == Kind::Tsc)?;
    Some(Rates {
        timestamp: source.frequency(),
        timer: Frequency::from_hz(vlapic.timer_frequency())?,
    })
}

/// The handler of the host's vector.
///
/// An arrival is the host's while the real timer is, or once more after it
/// was given back with an expiry still on its way; anything else on the vector
/// is passed on to whichever guest it was meant for.
fn expired(_: &Interrupt) -> Disposition {
    let (Ok(vlapic), Ok(local)) = (current(), apic::local()) else {
        return Disposition::Passed;
    };
    let host = vlapic.host_timer();
    if !host.claims_arrival() {
        return Disposition::Passed;
    }
    #[cfg(not(feature = "no-crash"))]
    let in_service = VECTOR.get().map(|vector| local.in_service(*vector));
    local.end_of_interrupt();
    #[cfg(not(feature = "no-crash"))]
    if let Some(vector) = VECTOR.get() {
        vlapic.record(
            Event::new(
                TraceKind::PhysicalEoi,
                [
                    Some(u64::from(vector.number())),
                    in_service.map(u64::from),
                    Some(u64::from(local.in_service(*vector))),
                    Some(u64::from(vlapic.ledger().holds(*vector))),
                    vlapic
                        .request_slot(usize::from(vector.number()) / u32::BITS as usize)
                        .map(u64::from),
                    Some(Outcome::Success as u64),
                    None,
                    Some(u64::from(local.arrived_level(*vector))),
                ],
            )
            .retain(Sticky::PhysicalTimer),
        );
    }
    // Failure is latched by `settle`; the exit loop stops rather than entering
    // a guest whose timer no longer matches its recorded state.
    let _settled = settle(
        vlapic,
        local,
        &mut host.kept.lock(),
        processor::timestamp(),
        Moved::Fired,
    );
    Disposition::Consumed
}

#[cfg(test)]
mod tests {
    //! Arrival entitlement, programming certification, and sticky failures.

    use super::*;

    #[test]
    fn a_stray_is_consumed_even_when_the_timer_has_been_retaken() {
        let timer = HostTimer::new();
        timer.stray.store(true, Ordering::Release);
        timer.held.store(true, Ordering::Release);
        assert!(timer.claims_arrival());
        assert!(!timer.stray.load(Ordering::Acquire));
        timer.held.store(false, Ordering::Release);
        assert!(!timer.claims_arrival());
    }

    #[test]
    fn a_released_timer_accepts_only_one_recorded_stray() {
        let timer = HostTimer::new();
        assert!(!timer.claims_arrival());
        timer.stray.store(true, Ordering::Release);
        assert!(timer.claims_arrival());
        assert!(!timer.claims_arrival());
    }

    #[test]
    fn a_failed_reload_does_not_certify_an_arm() {
        let software = Software::stopped();
        let rate = Frequency::from_hz(1_000_000_000).unwrap();
        let timer = Counting {
            timer: &software,
            now: 100,
            rates: Rates {
                timestamp: rate,
                timer: rate,
            },
        };
        let mut armed = None;
        assert_eq!(arm(&timer, &mut armed, 200, 100), Ok(()));
        assert_eq!(armed, Some(200));
        timer
            .configure(None, HardwareMode::Deadline, Divisor::By1)
            .unwrap();
        assert_eq!(
            arm(&timer, &mut armed, 300, 200),
            Err(ApicError::WrongTimerMode)
        );
        assert_eq!(armed, None);
    }

    #[test]
    fn a_running_guest_keeps_an_early_arm_and_a_sleep_corrects_it() {
        for moved in [Moved::Changed, Moved::Expired] {
            assert!(rearms(None, 200, moved));
            assert!(rearms(Some(300), 200, moved));
            assert!(!rearms(Some(200), 200, moved));
            assert!(!rearms(Some(100), 200, moved));
        }
        assert!(rearms(Some(100), 200, Moved::Resting));
        assert!(rearms(Some(300), 200, Moved::Resting));
        assert!(!rearms(Some(200), 200, Moved::Resting));
        assert!(rearms(Some(200), 200, Moved::Fired));
    }

    #[test]
    fn a_programming_failure_survives_ownership_changes() {
        let timer = HostTimer::new();
        assert_eq!(timer.check(), Ok(()));
        timer.failed.store(true, Ordering::Release);
        for held in [true, false, true] {
            timer.held.store(held, Ordering::Release);
            assert_eq!(timer.check(), Err(VlapicError::TimerFailed));
        }
    }

    #[test]
    fn restore_failure_retains_the_only_countdown_until_programming_succeeds() {
        let host = HostTimer::new();
        let rate = Frequency::from_hz(1_000_000_000).unwrap();
        let rates = Rates {
            timestamp: rate,
            timer: rate,
        };
        let guest = Software::captured(
            Captured {
                mode: HardwareMode::OneShot,
                delivery: Some(Vector::new(0xEF)),
                divisor: Divisor::By1,
                initial: 100,
                remaining: 75,
                deadline: 0,
            },
            100,
            rates,
        );
        let mut kept = Some(Held {
            deadlines: Appointments::default(),
            guest,
            rates,
            armed: None,
            waiting: false,
            resident: false,
        });
        host.held.store(true, Ordering::Release);
        assert_eq!(
            finish_release(&mut kept, &host, Err(ApicError::WrongTimerMode)),
            Err(ApicError::WrongTimerMode)
        );
        assert!(host.held());
        assert_eq!(kept.as_ref().unwrap().guest.remaining(100, rates), 75);
        assert_eq!(finish_release(&mut kept, &host, Ok(())), Ok(()));
        assert!(kept.is_none());
        assert!(!host.held());
    }
}

#[cfg(all(test, not(feature = "no-crash")))]
mod watchdog_tests {
    //! A capture cannot wait for the timer it interrupted.

    use super::HostTimer;

    #[test]
    fn a_busy_timer_is_unavailable_instead_of_waited_for() {
        let timer = HostTimer::new();
        let held = timer.kept.lock();
        assert!(timer.watchdog().deadlines.is_none());
        drop(held);
        let sampled = timer.watchdog();
        assert!(!sampled.held);
        let deadlines = sampled.deadlines.unwrap();
        assert!(
            deadlines
                .host
                .iter()
                .all(|(_, deadline)| deadline.is_none())
        );
        assert_eq!(deadlines.guest_next, None);
    }
}
