//! The guest's timer counted in software, for as long as the real one is
//! keeping an appointment of the host's.
//!
//! The real timer is one count and one comparison, and while it is counting
//! towards a moment the host chose it cannot count the guest's as well. So the
//! guest's timer is then this: what the real one would be holding — the mode,
//! what it delivers, the divide, the count it was started from, or the deadline
//! — and the arithmetic that answers, from those, whatever the real one would
//! have answered. The guest's own registers are not copied here; they are the
//! register file's, and only what hardware would otherwise hold is.
//!
//! # Moments rather than counts
//!
//! A started count is remembered as the moment it was at its initial value —
//! its origin, on the physical timestamp counter — so that what it has left,
//! and when it next expires, are functions of the moment they are asked at and
//! nothing has to tick. A periodic count's origin moves forward by whole
//! periods as its expiries are taken and by nothing else, which is what keeps
//! its phase: an expiry taken late is late, and the next one is not.
//!
//! Every operation takes the moment it happens at, read once by its caller,
//! so that one operation sees one moment throughout — the way the real timer
//! answers a sequence of register accesses from one count.
//!
//! # Expiries are taken before anything else is asked
//!
//! An expiry belongs to the configuration in force when it fell due, so every
//! operation is preceded by [`Software::catch_up`] to the moment it happens
//! at. A timer masked until that moment has its expiries dropped, as masking
//! drops them on hardware, and one unmasked then delivers only what falls due
//! afterwards.

use core::cell::Cell;

use apic::{ApicError, Divisor, TimerMode as HardwareMode};
use clock::Frequency;
use descriptors::Vector;

use crate::hardware::timer::clamp::Physical;

/// The two rates a count is converted between.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Rates {
    /// The timestamp counter's, which every moment here is a reading of.
    pub(super) timestamp: Frequency,
    /// The local timer's, undivided — measured, because no register reports
    /// it.
    pub(super) timer: Frequency,
}

impl Rates {
    /// Whole divided timer ticks that pass in `span` timestamp ticks.
    pub(super) fn ticks(self, span: u64, divisor: Divisor) -> u64 {
        narrow(
            u128::from(span) * u128::from(self.timer.hz())
                / (u128::from(self.timestamp.hz()) * u128::from(divisor.ratio())),
        )
    }

    /// Timestamp ticks that `ticks` divided timer ticks take, rounded up so
    /// that a moment worked out from it is never before the count really runs
    /// out.
    pub(super) fn span(self, ticks: u64, divisor: Divisor) -> u64 {
        narrow(
            (u128::from(ticks) * u128::from(divisor.ratio()) * u128::from(self.timestamp.hz()))
                .div_ceil(u128::from(self.timer.hz())),
        )
    }

    /// The undivided count that runs out no earlier than `span` timestamp
    /// ticks from now.
    ///
    /// Never zero, which the architecture reads as a stopped timer rather than
    /// one due at once, and never more than the register holds: a moment
    /// further away than that is reached by arming again when the count runs
    /// out early.
    pub(super) fn countdown(self, span: u64) -> u32 {
        let ticks = narrow(
            (u128::from(span) * u128::from(self.timer.hz()))
                .div_ceil(u128::from(self.timestamp.hz())),
        );
        u32::try_from(ticks).unwrap_or(u32::MAX).max(1)
    }
}

/// What the real timer would be holding for the guest.
///
/// Its fields are cells because the operations on it are the real timer's,
/// which [`Physical`] takes by shared reference, and because only the
/// processor it belongs to ever reaches it, with its interrupts masked — the
/// lock it is kept behind is what makes that a property of the type.
///
/// One invariant joins them: a count is running only in a counting mode and
/// from a count that is not zero, which is the architecture's own spelling of
/// a stopped timer.
#[derive(Debug)]
pub(super) struct Software {
    /// The mode the guest's entry selects.
    mode: Cell<HardwareMode>,
    /// What an expiry delivers, or `None` while the entry delivers nothing.
    delivery: Cell<Option<Vector>>,
    /// How far the timer's clock is divided.
    divisor: Cell<Divisor>,
    /// The count it was last started from, and what a periodic count reloads.
    initial: Cell<u32>,
    /// When the running count was at its initial value, or `None` while it is
    /// stopped.
    origin: Cell<Option<u64>>,
    /// The moment a deadline-mode timer fires at, or zero while none is armed.
    deadline: Cell<u64>,
}

impl Software {
    /// Copies the private keeper state without catching up or consuming expiry.
    #[cfg(not(feature = "no-crash"))]
    pub(super) fn recorded(&self, now: u64, rates: Rates) -> Recorded {
        Recorded {
            origin: self.origin.get(),
            initial: self.initial.get(),
            deadline: self.deadline.get(),
            remaining: self.remaining(now, rates),
        }
    }

    /// A timer that counts nothing and delivers nothing.
    pub(super) const fn stopped() -> Self {
        Self {
            mode: Cell::new(HardwareMode::OneShot),
            delivery: Cell::new(None),
            divisor: Cell::new(Divisor::By2),
            initial: Cell::new(0),
            origin: Cell::new(None),
            deadline: Cell::new(0),
        }
    }

    /// The guest's timer as the real one held it at `now`.
    ///
    /// A count is carried across with the moment it started at worked back
    /// from what it had left, so it runs out when the real one would have.
    /// A deadline already reached is not carried: hardware has fired it, or
    /// is about to, and that expiry reaches the guest the way every one of
    /// the real timer's does.
    pub(super) fn captured(captured: Captured, now: u64, rates: Rates) -> Self {
        let Captured {
            mode,
            delivery,
            divisor,
            initial,
            remaining,
            deadline,
        } = captured;
        let counting = mode != HardwareMode::Deadline && remaining != 0;
        let origin = counting.then(|| {
            now.saturating_sub(rates.span(u64::from(initial.saturating_sub(remaining)), divisor))
        });
        Self {
            mode: Cell::new(mode),
            delivery: Cell::new(delivery),
            divisor: Cell::new(divisor),
            // Whichever is larger, so that a count is never running from less
            // than it has left — which no real timer reports, and which would
            // put the origin after the moment of capture.
            initial: Cell::new(if counting {
                initial.max(remaining)
            } else {
                initial
            }),
            origin: Cell::new(origin),
            deadline: Cell::new(if mode == HardwareMode::Deadline && deadline > now {
                deadline
            } else {
                0
            }),
        }
    }

    /// What the count has left at `now`, as the current-count register would
    /// read.
    pub(super) fn remaining(&self, now: u64, rates: Rates) -> u32 {
        let Some(origin) = self.origin.get() else {
            return 0;
        };
        let initial = u64::from(self.initial.get());
        let elapsed = rates.ticks(now.saturating_sub(origin), self.divisor.get());
        let left = match self.mode.get() {
            HardwareMode::Periodic => initial - elapsed % initial,
            HardwareMode::OneShot => initial.saturating_sub(elapsed),
            HardwareMode::Deadline => 0,
        };
        // Never more than the initial count, which is a `u32`.
        u32::try_from(left).unwrap_or(u32::MAX)
    }

    /// The moment the timer next expires at, whether or not the expiry
    /// delivers anything.
    pub(super) fn next(&self, rates: Rates) -> Option<u64> {
        match self.mode.get() {
            HardwareMode::Deadline => Some(self.deadline.get()).filter(|deadline| *deadline != 0),
            HardwareMode::OneShot | HardwareMode::Periodic => self.origin.get().map(|origin| {
                origin.saturating_add(rates.span(u64::from(self.initial.get()), self.divisor.get()))
            }),
        }
    }

    /// The moment the timer next delivers something at.
    pub(super) fn next_delivery(&self, rates: Rates) -> Option<u64> {
        self.delivery.get().and(self.next(rates))
    }

    /// Takes whatever expiry has fallen due by `now`, and answers what it
    /// owes the guest.
    ///
    /// One expiry however many periods have passed, because one is what
    /// hardware gives: a periodic timer whose interrupt is still requested
    /// when it expires again sets the bit already set. A one-shot stops, a
    /// deadline is cleared as hardware clears it, and a periodic count's
    /// origin moves on by the whole periods that have gone.
    pub(super) fn catch_up(&self, now: u64, rates: Rates) -> Option<Expiry> {
        self.next(rates).filter(|due| *due <= now)?;
        match (self.mode.get(), self.origin.get()) {
            (HardwareMode::Deadline, _) => self.deadline.set(0),
            (HardwareMode::Periodic, Some(origin)) => {
                let divisor = self.divisor.get();
                let period = u64::from(self.initial.get());
                let periods = rates.ticks(now - origin, divisor) / period;
                self.origin.set(Some(
                    origin.saturating_add(rates.span(periods * period, divisor)),
                ));
            }
            (HardwareMode::OneShot | HardwareMode::Periodic, _) => self.origin.set(None),
        }
        Some(self.delivery.get().map_or(Expiry::Masked, Expiry::Delivers))
    }

    /// How the real timer is to take the guest's back at `now`.
    ///
    /// Anything but a running periodic count is handed back at once: a
    /// deadline is absolute and is written back as it stands, and a one-shot
    /// is restarted from what it has left. A periodic count cannot be — the
    /// register a count is restarted from is the one every later period
    /// reloads, so restarting it from what is left would shorten every period
    /// after this one. It is handed back at an expiry instead, restarted from
    /// a whole period there, so its phase moves by no more than how late the
    /// expiry was taken.
    pub(super) fn hand_back(&self, now: u64, rates: Rates, at_expiry: bool) -> HandBack {
        match self.mode.get() {
            HardwareMode::Deadline => HandBack::Now(match self.deadline.get() {
                0 => Restart::Stopped,
                deadline => Restart::Deadline(deadline),
            }),
            HardwareMode::OneShot => HandBack::Now(match self.remaining(now, rates) {
                0 => Restart::Stopped,
                left => Restart::Count(left),
            }),
            HardwareMode::Periodic => match self.next(rates) {
                None => HandBack::Now(Restart::Stopped),
                Some(_) if at_expiry => HandBack::Now(Restart::Count(self.initial.get())),
                Some(edge) => HandBack::At(edge),
            },
        }
    }

    /// Says what the timer delivers, in which mode, at which rate, as
    /// [`apic::Timer::configure`] does — starting nothing.
    ///
    /// Crossing into or out of deadline mode disarms the timer, count and
    /// deadline both. A new divide leaves a running count where it is and
    /// counts what is left at the new rate.
    fn configure(
        &self,
        now: u64,
        rates: Rates,
        delivery: Option<Vector>,
        mode: HardwareMode,
        divisor: Divisor,
    ) {
        let crossing =
            (mode == HardwareMode::Deadline) != (self.mode.get() == HardwareMode::Deadline);
        if crossing {
            self.initial.set(0);
            self.origin.set(None);
            self.deadline.set(0);
        } else if divisor != self.divisor.get() && self.origin.get().is_some() {
            let gone = self.initial.get() - self.remaining(now, rates);
            self.origin.set(Some(
                now.saturating_sub(rates.span(u64::from(gone), divisor)),
            ));
        }
        self.mode.set(mode);
        self.delivery.set(delivery);
        self.divisor.set(divisor);
    }

    /// Starts the count from `count` at `now`, or stops it for zero, as
    /// [`apic::Timer::reload`] does.
    fn reload(&self, now: u64, count: u32) -> Result<(), ApicError> {
        if self.mode.get() == HardwareMode::Deadline {
            return Err(ApicError::WrongTimerMode);
        }
        self.initial.set(count);
        self.origin.set((count != 0).then_some(now));
        Ok(())
    }

    /// Stops the timer and stops it delivering, as [`apic::Timer::disarm`]
    /// does — which leaves its entry masked in the mode a cleared entry
    /// selects.
    pub(super) fn disarm(&self) {
        self.mode.set(HardwareMode::OneShot);
        self.delivery.set(None);
        self.initial.set(0);
        self.origin.set(None);
        self.deadline.set(0);
    }

    /// The moment a deadline-mode timer fires at, or zero.
    pub(super) fn deadline(&self) -> u64 {
        self.deadline.get()
    }

    /// Arms the deadline, as [`apic::Timer::set_deadline`] does.
    ///
    /// # Errors
    ///
    /// [`ApicError::WrongTimerMode`] outside deadline mode, where the
    /// architecture ignores the write.
    pub(super) fn set_deadline(&self, deadline: u64) -> Result<(), ApicError> {
        if self.mode.get() != HardwareMode::Deadline {
            return Err(ApicError::WrongTimerMode);
        }
        self.deadline.set(deadline);
        Ok(())
    }
}

/// Non-mutating private keeper state for a diagnostic record.
#[cfg(not(feature = "no-crash"))]
pub(super) struct Recorded {
    /// Physical timestamp at the start of the current count.
    pub(super) origin: Option<u64>,
    /// Captured or emulated reload count, distinct from the guest shadow.
    pub(super) initial: u32,
    /// Physical-domain deadline, zero when stopped.
    pub(super) deadline: u64,
    /// Remaining count at the observation.
    pub(super) remaining: u32,
}

/// What the real timer held for the guest when the host took it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Captured {
    /// The mode its entry selected.
    pub(super) mode: HardwareMode,
    /// What it delivered.
    pub(super) delivery: Option<Vector>,
    /// The divide it counted at.
    pub(super) divisor: Divisor,
    /// The count it was last started from.
    pub(super) initial: u32,
    /// What it had left.
    pub(super) remaining: u32,
    /// The deadline it was armed at, or zero.
    pub(super) deadline: u64,
}

/// What one expiry owes the guest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Expiry {
    /// This vector, requested as an arrival would be.
    Delivers(Vector),
    /// Nothing: the entry was masked.
    Masked,
}

/// When the guest's timer can be given back to the real one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum HandBack {
    /// Now, restarted this way.
    Now(Restart),
    /// At this moment, which is the timer's next expiry.
    At(u64),
}

/// How the real timer is restarted with the guest's timer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Restart {
    /// It is not: there is nothing left to count.
    Stopped,
    /// From this count.
    Count(u32),
    /// At this deadline.
    Deadline(u64),
}

/// What the real timer is to do next, while the host holds it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Plan {
    /// Count towards this moment and expire there.
    Arm(u64),
    /// Count towards nothing, and stay the host's.
    Rest,
    /// Take the guest's timer back, restarted this way.
    Release(Restart),
}

/// What the real timer does next, given the host's deadline, if it still has
/// one, and the guest's timer.
///
/// With a deadline, the real timer counts towards whichever comes first of it
/// and the guest's next delivery; a masked guest timer delivers nothing and is
/// not counted towards. Without one, the guest's timer is handed back — or,
/// for a periodic count not yet at an expiry, the real timer counts to that
/// expiry and the question is asked again there.
///
/// Where the host keeps the timer for good, as `resident` says, it is never
/// handed back: without a deadline it counts towards the guest's next delivery
/// alone, or rests where there is none.
pub(super) fn plan(
    host: Option<u64>,
    guest: &Software,
    now: u64,
    rates: Rates,
    at_expiry: bool,
    resident: bool,
) -> Plan {
    if resident {
        return host
            .into_iter()
            .chain(guest.next_delivery(rates))
            .min()
            .map_or(Plan::Rest, Plan::Arm);
    }
    if let Some(host) = host {
        return Plan::Arm(
            guest
                .next_delivery(rates)
                .map_or(host, |delivery| delivery.min(host)),
        );
    }
    match guest.hand_back(now, rates, at_expiry) {
        HandBack::Now(restart) => Plan::Release(restart),
        HandBack::At(edge) => Plan::Arm(edge),
    }
}

/// The software timer at one moment, offering the operations the real one
/// does, so that everything written against the real timer works on it
/// unchanged.
pub(super) struct Counting<'a> {
    /// The timer.
    pub(super) timer: &'a Software,
    /// The moment the operation happens at.
    pub(super) now: u64,
    /// The rates its counts are converted at.
    pub(super) rates: Rates,
}

impl Physical for Counting<'_> {
    fn remaining(&self) -> u32 {
        self.timer.remaining(self.now, self.rates)
    }

    fn initial(&self) -> u32 {
        self.timer.initial.get()
    }

    fn configure(
        &self,
        delivery: Option<Vector>,
        mode: HardwareMode,
        divisor: Divisor,
    ) -> Result<(), ApicError> {
        self.timer
            .configure(self.now, self.rates, delivery, mode, divisor);
        Ok(())
    }

    fn reload(&self, count: u32) -> Result<(), ApicError> {
        self.timer.reload(self.now, count)
    }

    fn exclusively<T>(&self, sequence: impl FnOnce() -> T) -> T {
        // Already: the software timer is only ever reached with this
        // processor's interrupts masked.
        sequence()
    }
}

/// A `u128` intermediate brought back to `u64`, saturating: a span longer than
/// the counter can express is one nothing here will ever reach.
fn narrow(value: u128) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    //! The guest's timer has to answer exactly as the real one would whoever
    //! is counting it, and the host's appointments have to be kept around it.
    //! Every mode, masked and not, through every transition of ownership.

    use apic::{ApicError, Divisor, TimerMode as HardwareMode};
    use clock::Frequency;
    use descriptors::Vector;

    use super::{Captured, Counting, Expiry, HandBack, Plan, Rates, Restart, Software, plan};
    use crate::hardware::timer::clamp::{Physical, Reconfigured, floor, reconfigure};

    /// A vector the guest's timer is armed with.
    const VECTOR: Vector = Vector::new(0x30);

    /// A 3 GHz timestamp counter and a 100 MHz timer: thirty timestamp ticks
    /// to every undivided timer tick, so conversions are exact and readable.
    fn rates() -> Rates {
        Rates {
            timestamp: Frequency::from_hz(3_000_000_000).expect("not zero"),
            timer: Frequency::from_hz(100_000_000).expect("not zero"),
        }
    }

    /// When the tests start.
    const START: u64 = 1_000_000;

    /// A guest timer as hardware held it, delivering unless `masked`.
    fn captured(mode: HardwareMode, initial: u32, remaining: u32, masked: bool) -> Software {
        Software::captured(
            Captured {
                mode,
                delivery: (!masked).then_some(VECTOR),
                divisor: Divisor::By1,
                initial,
                remaining,
                deadline: 0,
            },
            START,
            rates(),
        )
    }

    /// The same timer seen at `now`.
    fn at(timer: &Software, now: u64) -> Counting<'_> {
        Counting {
            timer,
            now,
            rates: rates(),
        }
    }

    #[test]
    fn conversions_round_towards_the_count_running_out_later() {
        let rates = rates();
        assert_eq!(rates.ticks(30, Divisor::By1), 1);
        assert_eq!(rates.ticks(29, Divisor::By1), 0);
        assert_eq!(rates.ticks(480, Divisor::By16), 1);
        assert_eq!(rates.span(1, Divisor::By1), 30);
        assert_eq!(rates.span(1, Divisor::By16), 480);
        // A whole number of ticks always comes back as itself, which is what
        // makes a captured count run out when the real one would have.
        for ticks in [0, 1, 7, 1_000, u64::from(u32::MAX)] {
            assert_eq!(
                rates.ticks(rates.span(ticks, Divisor::By8), Divisor::By8),
                ticks
            );
        }
    }

    #[test]
    fn a_countdown_is_never_zero_and_never_beyond_the_register() {
        let rates = rates();
        assert_eq!(rates.countdown(0), 1);
        assert_eq!(rates.countdown(1), 1);
        assert_eq!(rates.countdown(30), 1);
        assert_eq!(rates.countdown(31), 2);
        assert_eq!(rates.countdown(u64::MAX), u32::MAX);
    }

    #[test]
    fn a_captured_count_runs_out_when_the_real_one_would_have() {
        for mode in [HardwareMode::OneShot, HardwareMode::Periodic] {
            let timer = captured(mode, 1_000, 400, false);
            assert_eq!(timer.remaining(START, rates()), 400, "{mode:?}");
            assert_eq!(timer.remaining(START + 30 * 100, rates()), 300, "{mode:?}");
            assert_eq!(timer.next(rates()), Some(START + 30 * 400), "{mode:?}");
        }
    }

    #[test]
    fn a_stopped_count_is_captured_stopped() {
        for mode in [HardwareMode::OneShot, HardwareMode::Periodic] {
            let timer = captured(mode, 1_000, 0, false);
            assert_eq!(timer.remaining(START, rates()), 0, "{mode:?}");
            assert_eq!(timer.next(rates()), None, "{mode:?}");
        }
    }

    #[test]
    fn a_deadline_already_reached_is_left_to_hardware() {
        let timer = |deadline| {
            Software::captured(
                Captured {
                    mode: HardwareMode::Deadline,
                    delivery: Some(VECTOR),
                    divisor: Divisor::By1,
                    initial: 0,
                    remaining: 0,
                    deadline,
                },
                START,
                rates(),
            )
        };
        assert_eq!(timer(START + 1).deadline(), START + 1);
        assert_eq!(timer(START).deadline(), 0, "hardware fires it");
        assert_eq!(timer(0).deadline(), 0, "nothing was armed");
    }

    #[test]
    fn a_one_shot_delivers_once_and_stops() {
        let timer = captured(HardwareMode::OneShot, 1_000, 1_000, false);
        let due = START + 30 * 1_000;
        assert_eq!(timer.catch_up(due - 1, rates()), None);
        assert_eq!(timer.catch_up(due, rates()), Some(Expiry::Delivers(VECTOR)));
        assert_eq!(timer.catch_up(due * 2, rates()), None);
        assert_eq!(timer.remaining(due * 2, rates()), 0);
    }

    #[test]
    fn a_masked_expiry_is_taken_and_delivers_nothing() {
        for mode in [HardwareMode::OneShot, HardwareMode::Periodic] {
            let timer = captured(mode, 1_000, 1_000, true);
            assert_eq!(timer.next_delivery(rates()), None, "{mode:?}");
            assert_eq!(
                timer.catch_up(START + 30 * 1_000, rates()),
                Some(Expiry::Masked),
                "{mode:?}"
            );
        }
        // And an expiry that fell due while masked is not delivered by
        // unmasking afterwards, because it was taken before the unmasking.
        let timer = captured(HardwareMode::OneShot, 1_000, 1_000, true);
        let later = START + 30 * 2_000;
        assert_eq!(timer.catch_up(later, rates()), Some(Expiry::Masked));
        at(&timer, later)
            .configure(Some(VECTOR), HardwareMode::OneShot, Divisor::By1)
            .expect("the software timer refuses nothing");
        assert_eq!(timer.next_delivery(rates()), None);
    }

    #[test]
    fn a_periodic_count_keeps_its_phase_however_late_its_expiries_are_taken() {
        let timer = captured(HardwareMode::Periodic, 1_000, 1_000, false);
        let period = 30 * 1_000;
        // Taken late, and once for two and a half periods, as hardware
        // coalesces them.
        let late = START + period * 5 / 2;
        assert_eq!(
            timer.catch_up(late, rates()),
            Some(Expiry::Delivers(VECTOR))
        );
        assert_eq!(timer.next(rates()), Some(START + 3 * period));
        assert_eq!(timer.remaining(late, rates()), 500);
        assert_eq!(timer.catch_up(START + 3 * period - 1, rates()), None);
        assert_eq!(
            timer.catch_up(START + 3 * period, rates()),
            Some(Expiry::Delivers(VECTOR))
        );
        assert_eq!(timer.next(rates()), Some(START + 4 * period));
    }

    #[test]
    fn a_new_divide_leaves_what_is_left_and_counts_it_at_the_new_rate() {
        let timer = captured(HardwareMode::OneShot, 1_000, 600, false);
        at(&timer, START)
            .configure(Some(VECTOR), HardwareMode::OneShot, Divisor::By4)
            .expect("the software timer refuses nothing");
        assert_eq!(timer.remaining(START, rates()), 600);
        assert_eq!(timer.next(rates()), Some(START + 600 * 4 * 30));
    }

    #[test]
    fn crossing_into_or_out_of_deadline_mode_disarms_everything() {
        let timer = captured(HardwareMode::OneShot, 1_000, 600, false);
        let now = at(&timer, START);
        now.configure(Some(VECTOR), HardwareMode::Deadline, Divisor::By1)
            .expect("the software timer refuses nothing");
        assert_eq!(timer.next(rates()), None);
        assert_eq!(now.reload(5), Err(ApicError::WrongTimerMode));
        timer.set_deadline(START + 10).expect("in deadline mode");
        assert_eq!(timer.next_delivery(rates()), Some(START + 10));
        now.configure(Some(VECTOR), HardwareMode::Periodic, Divisor::By1)
            .expect("the software timer refuses nothing");
        assert_eq!((timer.deadline(), timer.next(rates())), (0, None));
        assert_eq!(timer.set_deadline(START), Err(ApicError::WrongTimerMode));
    }

    #[test]
    fn a_count_of_zero_stops_and_a_disarm_stops_everything() {
        let timer = captured(HardwareMode::Periodic, 1_000, 600, false);
        let now = at(&timer, START);
        now.reload(0).expect("a counting mode");
        assert_eq!((now.remaining(), timer.next(rates())), (0, None));
        now.reload(50).expect("a counting mode");
        assert_eq!(now.remaining(), 50);
        timer.disarm();
        assert_eq!((now.remaining(), timer.next(rates())), (0, None));
        assert_eq!(timer.next_delivery(rates()), None);
    }

    #[test]
    fn the_floor_is_applied_to_the_software_timer_as_to_the_real_one() {
        // The same sequence the real timer is put through, unchanged: a short
        // unmasked periodic count is raised to the floor.
        let timer = captured(HardwareMode::Periodic, 1, 1, true);
        let floor = floor(100_000_000, Divisor::By1);
        assert_eq!(
            reconfigure(
                &at(&timer, START),
                Some(VECTOR),
                HardwareMode::Periodic,
                Divisor::By1,
                floor
            ),
            Ok(Reconfigured::Raised {
                from: 1,
                to: 20_000
            })
        );
        assert_eq!(timer.next_delivery(rates()), Some(START + 30 * 20_000));
    }

    #[test]
    fn everything_but_a_running_periodic_count_is_handed_back_at_once() {
        let one_shot = captured(HardwareMode::OneShot, 1_000, 400, false);
        assert_eq!(
            one_shot.hand_back(START, rates(), false),
            HandBack::Now(Restart::Count(400))
        );
        let stopped = captured(HardwareMode::Periodic, 1_000, 0, false);
        assert_eq!(
            stopped.hand_back(START, rates(), false),
            HandBack::Now(Restart::Stopped)
        );
        let deadline = Software::stopped();
        at(&deadline, START)
            .configure(Some(VECTOR), HardwareMode::Deadline, Divisor::By1)
            .expect("the software timer refuses nothing");
        assert_eq!(
            deadline.hand_back(START, rates(), false),
            HandBack::Now(Restart::Stopped)
        );
        deadline.set_deadline(START + 99).expect("in deadline mode");
        assert_eq!(
            deadline.hand_back(START, rates(), false),
            HandBack::Now(Restart::Deadline(START + 99))
        );
    }

    #[test]
    fn a_periodic_count_is_handed_back_at_an_expiry_with_a_whole_period() {
        for masked in [false, true] {
            let timer = captured(HardwareMode::Periodic, 1_000, 400, masked);
            let edge = START + 30 * 400;
            assert_eq!(timer.hand_back(START, rates(), false), HandBack::At(edge));
            assert!(timer.catch_up(edge, rates()).is_some());
            assert_eq!(
                timer.hand_back(edge, rates(), true),
                HandBack::Now(Restart::Count(1_000))
            );
        }
    }

    #[test]
    fn the_real_timer_counts_to_whichever_comes_first() {
        let timer = captured(HardwareMode::OneShot, 1_000, 400, false);
        let guest = START + 30 * 400;
        assert_eq!(
            plan(Some(guest + 1), &timer, START, rates(), false, false),
            Plan::Arm(guest)
        );
        assert_eq!(
            plan(Some(guest - 1), &timer, START, rates(), false, false),
            Plan::Arm(guest - 1)
        );
        // A masked guest timer is not counted towards.
        let masked = captured(HardwareMode::OneShot, 1_000, 400, true);
        assert_eq!(
            plan(Some(guest + 1), &masked, START, rates(), false, false),
            Plan::Arm(guest + 1)
        );
        assert_eq!(
            plan(
                Some(guest + 1),
                &Software::stopped(),
                START,
                rates(),
                false,
                false
            ),
            Plan::Arm(guest + 1)
        );
    }

    #[test]
    fn without_a_host_deadline_the_guests_timer_is_released() {
        let timer = captured(HardwareMode::OneShot, 1_000, 400, false);
        assert_eq!(
            plan(None, &timer, START, rates(), false, false),
            Plan::Release(Restart::Count(400))
        );
        let periodic = captured(HardwareMode::Periodic, 1_000, 400, false);
        assert_eq!(
            plan(None, &periodic, START, rates(), false, false),
            Plan::Arm(START + 30 * 400)
        );
        assert_eq!(
            plan(None, &Software::stopped(), START, rates(), false, false),
            Plan::Release(Restart::Stopped)
        );
    }

    #[test]
    fn a_resident_host_counts_for_the_guest_instead_of_releasing() {
        let timer = captured(HardwareMode::OneShot, 1_000, 400, false);
        let guest = START + 30 * 400;
        assert_eq!(
            plan(None, &timer, START, rates(), false, true),
            Plan::Arm(guest)
        );
        assert_eq!(
            plan(Some(guest - 1), &timer, START, rates(), false, true),
            Plan::Arm(guest - 1)
        );
        let periodic = captured(HardwareMode::Periodic, 1_000, 400, false);
        assert_eq!(
            plan(None, &periodic, START, rates(), true, true),
            Plan::Arm(guest)
        );
        let masked = captured(HardwareMode::OneShot, 1_000, 400, true);
        assert_eq!(plan(None, &masked, START, rates(), false, true), Plan::Rest);
        assert_eq!(
            plan(None, &Software::stopped(), START, rates(), false, true),
            Plan::Rest
        );
    }

    mod props {
        //! The arithmetic and the counting over every rate, count and sequence
        //! of reloads, reconfigurations and elapsed time.

        use apic::{Divisor, TimerMode as HardwareMode};
        use clock::Frequency;
        use proptest::prelude::*;

        use super::{Expiry, Rates, Software, VECTOR};

        /// Every divide the register can select.
        const DIVISORS: [Divisor; 8] = [
            Divisor::By1,
            Divisor::By2,
            Divisor::By4,
            Divisor::By8,
            Divisor::By16,
            Divisor::By32,
            Divisor::By64,
            Divisor::By128,
        ];

        /// A timestamp counter of `timestamp` hertz and a timer no faster than
        /// it, which is every machine this runs on.
        fn rates(timestamp: u64, timer: u64) -> Rates {
            Rates {
                timestamp: Frequency::from_hz(timestamp).expect("not zero"),
                timer: Frequency::from_hz(timer.min(timestamp)).expect("not zero"),
            }
        }

        #[derive(Clone, Copy, Debug)]
        enum Step {
            /// The guest writes its initial count.
            Reload(u32),
            /// The guest selects a counting mode, masked or not, at a divide.
            Configure {
                periodic: bool,
                masked: bool,
                divisor: usize,
            },
            /// Time passes and the timer's expiries are taken.
            Advance(u64),
        }

        fn step() -> impl Strategy<Value = Step> {
            prop_oneof![
                (0_u32..5_000).prop_map(Step::Reload),
                (any::<bool>(), any::<bool>(), 0..DIVISORS.len()).prop_map(
                    |(periodic, masked, divisor)| Step::Configure {
                        periodic,
                        masked,
                        divisor
                    }
                ),
                (0_u64..2_000_000).prop_map(Step::Advance),
            ]
        }

        proptest! {
            /// A whole number of divided ticks converted to a span and back is
            /// itself, so a count carried into software runs out when the
            /// real one would have; a countdown is never zero and never
            /// shorter than the span it stands for.
            #[test]
            fn conversions_round_trip_at_every_rate(
                ticks in 0_u64..=u64::from(u32::MAX),
                divisor in 0..DIVISORS.len(),
                timestamp in 1_000_000_u64..10_000_000_000,
                timer in 1_000_000_u64..10_000_000_000,
            ) {
                let rates = rates(timestamp, timer);
                let divisor = DIVISORS[divisor];
                prop_assert_eq!(rates.ticks(rates.span(ticks, divisor), divisor), ticks);
                let span = rates.span(ticks, Divisor::By1);
                let countdown = rates.countdown(span);
                prop_assert!(countdown >= 1);
                if span > 0 && u64::from(countdown) < u64::from(u32::MAX) {
                    prop_assert!(rates.span(u64::from(countdown), Divisor::By1) >= span);
                }
            }

            /// However the guest drives it, the software timer reads what a
            /// real one would: never more than it was started from, never
            /// zero while a periodic count runs, nothing still due once its
            /// expiries are taken, a one-shot stopped by its expiry, and an
            /// expiry that delivers exactly while the entry is unmasked.
            #[test]
            fn the_software_timer_counts_as_hardware_does(
                steps in proptest::collection::vec(step(), 0..64),
            ) {
                let rates = rates(3_000_000_000, 100_000_000);
                let timer = Software::stopped();
                let mut now = 1_000_000_u64;
                let mut periodic = false;
                let mut masked = false;
                timer.configure(now, rates, Some(VECTOR), HardwareMode::OneShot, Divisor::By1);
                for step in steps {
                    match step {
                        Step::Reload(count) => {
                            prop_assert!(timer.reload(now, count).is_ok());
                        }
                        Step::Configure { periodic: wanted, masked: hidden, divisor } => {
                            periodic = wanted;
                            masked = hidden;
                            let mode = if periodic { HardwareMode::Periodic } else { HardwareMode::OneShot };
                            timer.configure(now, rates, (!masked).then_some(VECTOR), mode, DIVISORS[divisor]);
                        }
                        Step::Advance(span) => {
                            now += span;
                            let was_running = timer.next(rates).is_some();
                            match timer.catch_up(now, rates) {
                                Some(Expiry::Delivers(vector)) => {
                                    prop_assert!(!masked);
                                    prop_assert_eq!(vector, VECTOR);
                                }
                                Some(Expiry::Masked) => prop_assert!(masked),
                                None => {}
                            }
                            prop_assert!(timer.next(rates).is_none_or(|next| next > now));
                            if !periodic && was_running && timer.next(rates).is_none() {
                                prop_assert_eq!(timer.remaining(now, rates), 0);
                            }
                        }
                    }
                    let remaining = timer.remaining(now, rates);
                    prop_assert!(remaining <= timer.initial.get());
                    if periodic && timer.next(rates).is_some() {
                        prop_assert!(remaining >= 1);
                    }
                }
            }
        }
    }
}
