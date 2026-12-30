//! A running count of what a guest's guests' exits were, and whose.
//!
//! The guest's own exits are counted where they are answered; its guests'
//! never reach that path, so they are counted here instead, by the same rule:
//! nothing is written per exit, because writing is far slower than an exit, and
//! one summary goes out every [`NestedCensus::INTERVAL`] exits. Beside each
//! exit's code it counts where the exit went — to the guest, answered here, or
//! nowhere — which is what tells a guest's guest that is running from one that
//! is bouncing between the levels, and how often the guest's `VMRUN`s are
//! entered, refused, or ended by an exit this hypervisor made up. Where the
//! guest runs its guest with nested paging of its own, it counts how the
//! nested page faults were answered and how many flush points the guest
//! made, beside what the composed tables report of themselves.

use log::{Level, LevelFilter, STATIC_MAX_LEVEL, info, log_enabled};
use svm::ExitCode;

use crate::npf::Faulted;

/// Where an exit of a guest's guest went.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// To the guest, which asked to be told of it.
    Reflected,
    /// Answered here, and the guest's guest resumed.
    Answered,
    /// Nowhere: nothing answers it, and the processor stops.
    Unanswered,
}

/// One processor's counts of its guest's guests' exits.
///
/// Every count is kept for as long as the processor runs, which is what a
/// reader asking after the fact is owed. When Info logging is compiled in,
/// it is also kept for the summary's window, which starts afresh each interval.
#[derive(Debug)]
pub struct NestedCensus {
    /// The counts since the last summary.
    window: Counts,
    /// The counts since this processor started.
    lifetime: Counts,
}

/// Counts of a guest's guests' exits over some span.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Counts {
    /// Exits counted.
    pub exits: u64,
    /// Exits by the code they report, for every code with an intercept bit.
    pub codes: [u64; INTERCEPTED_CODES],
    /// Nested page faults, the one code above those that occurs.
    pub page_faults: u64,
    /// Every other code above them.
    pub others: u64,
    /// Exits by where they went, in [`Outcome`] order.
    pub outcomes: [u64; OUTCOMES],
    /// Exits the guest was told of that the processor never took.
    pub synthesized: u64,
    /// The guest's `VMRUN`s that entered its guest.
    pub entered: u64,
    /// The guest's `VMRUN`s refused with `VMEXIT_INVALID`.
    pub refused: u64,
    /// Nested page faults of a guest's guest on composed tables, by how they
    /// were answered: described, handed to the guest, served here.
    pub faults: [u64; FAULTED],
    /// Points at which the guest relied on its edits to its nested tables.
    pub flush_points: u64,
    /// Entries of the guest's guest with an interrupt of the guest's owed and
    /// nothing armed to deliver it. Zero.
    pub unarmed: u64,
    /// Nested page faults of a guest's guest past what composed tables hold,
    /// at an address the guest's five-level tables may translate.
    pub beyond_reach: u64,
}

impl Counts {
    /// Nothing counted.
    const ZERO: Self = Self {
        exits: 0,
        codes: [0; INTERCEPTED_CODES],
        page_faults: 0,
        others: 0,
        outcomes: [0; OUTCOMES],
        synthesized: 0,
        entered: 0,
        refused: 0,
        faults: [0; FAULTED],
        flush_points: 0,
        unarmed: 0,
        beyond_reach: 0,
    };

    /// Counts one exit reporting `code` that went where `outcome` says.
    ///
    /// Saturating, because a counter that wrapped would report a busy guest
    /// as an idle one.
    fn exit(&mut self, code: ExitCode, outcome: Outcome) {
        if let Some(count) = usize::try_from(code.bits())
            .ok()
            .and_then(|index| self.codes.get_mut(index))
        {
            *count = count.saturating_add(1);
        } else if code == ExitCode::NPF {
            self.page_faults = self.page_faults.saturating_add(1);
        } else {
            self.others = self.others.saturating_add(1);
        }
        let outcome = &mut self.outcomes[outcome as usize];
        *outcome = outcome.saturating_add(1);
        self.exits = self.exits.saturating_add(1);
    }
}

impl NestedCensus {
    /// Whether a summary can be logged in this build. A constant so quiet
    /// images omit all window counting, scans and resets.
    const WINDOW_ENABLED: bool = matches!(
        STATIC_MAX_LEVEL,
        LevelFilter::Info | LevelFilter::Debug | LevelFilter::Trace
    );

    /// Exits between summaries.
    const INTERVAL: u64 = 2_000;

    /// How many codes one summary names, most frequent first.
    const NAMED: usize = 6;

    /// A census that has counted nothing.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            window: Counts::ZERO,
            lifetime: Counts::ZERO,
        }
    }

    /// Everything counted since this processor started.
    #[must_use]
    pub const fn lifetime(&self) -> &Counts {
        &self.lifetime
    }

    /// Counts one exit of a guest's guest reporting `code` that went where
    /// `outcome` says, and writes a summary if enough have accumulated —
    /// answering whether its log target was enabled, for whatever reports
    /// beside it.
    pub fn exit(&mut self, code: ExitCode, outcome: Outcome) -> bool {
        self.lifetime.exit(code, outcome);
        if !Self::WINDOW_ENABLED {
            return false;
        }
        self.window.exit(code, outcome);
        if self.window.exits < Self::INTERVAL {
            return false;
        }
        // Debug, not Info: these periodic summaries recur often enough to swamp
        // a ring-buffer log, so they are kept off at the default Info level.
        let enabled = log_enabled!(Level::Debug);
        if enabled {
            self.summarize();
        }
        self.window = Counts::ZERO;
        enabled
    }

    /// Counts a nested page fault of a guest's guest on composed tables,
    /// answered as `faulted` says.
    pub const fn fault(&mut self, faulted: &Faulted) {
        let index = match faulted {
            Faulted::Resolved => 0,
            Faulted::Reflected => 1,
            Faulted::Served(_) => 2,
        };
        if Self::WINDOW_ENABLED {
            self.window.faults[index] = self.window.faults[index].saturating_add(1);
        }
        self.lifetime.faults[index] = self.lifetime.faults[index].saturating_add(1);
    }

    /// Counts a point at which the guest relied on its edits to the nested
    /// tables of a guest it runs with nested paging of its own.
    pub const fn flush_point(&mut self) {
        if Self::WINDOW_ENABLED {
            self.window.flush_points = self.window.flush_points.saturating_add(1);
        }
        self.lifetime.flush_points = self.lifetime.flush_points.saturating_add(1);
    }

    /// Counts an exit the guest was told of that the processor never took.
    pub const fn synthesized(&mut self) {
        if Self::WINDOW_ENABLED {
            self.window.synthesized = self.window.synthesized.saturating_add(1);
        }
        self.lifetime.synthesized = self.lifetime.synthesized.saturating_add(1);
    }

    /// Counts an entry of the guest's guest with an interrupt of the guest's
    /// owed and nothing armed to deliver it, answering whether it is the first
    /// this processor has counted.
    pub const fn unarmed(&mut self) -> bool {
        if Self::WINDOW_ENABLED {
            self.window.unarmed = self.window.unarmed.saturating_add(1);
        }
        self.lifetime.unarmed = self.lifetime.unarmed.saturating_add(1);
        self.lifetime.unarmed == 1
    }

    /// Counts a nested page fault of a guest's guest past what composed tables
    /// hold, at an address the guest's five-level tables may translate,
    /// answering whether it is the first this processor has counted.
    pub const fn beyond_reach(&mut self) -> bool {
        if Self::WINDOW_ENABLED {
            self.window.beyond_reach = self.window.beyond_reach.saturating_add(1);
        }
        self.lifetime.beyond_reach = self.lifetime.beyond_reach.saturating_add(1);
        self.lifetime.beyond_reach == 1
    }

    /// Counts a `VMRUN` of the guest's, entered where `entered` says so and
    /// refused otherwise.
    pub const fn vmrun(&mut self, entered: bool) {
        if entered {
            if Self::WINDOW_ENABLED {
                self.window.entered = self.window.entered.saturating_add(1);
            }
            self.lifetime.entered = self.lifetime.entered.saturating_add(1);
        } else {
            if Self::WINDOW_ENABLED {
                self.window.refused = self.window.refused.saturating_add(1);
            }
            self.lifetime.refused = self.lifetime.refused.saturating_add(1);
        }
    }

    /// Writes one summary. Called only when its log target is enabled, so
    /// filtering it out also avoids the scans.
    fn summarize(&mut self) {
        let window = &mut self.window;
        let [reflected, answered, unanswered] = window.outcomes;
        info!(
            "nested: {} exits of the guest's guest ({} in all): {reflected} to the guest, \
             {answered} answered here, {unanswered} unanswered; {} synthesized; {} VMRUNs \
             entered, {} refused",
            window.exits, self.lifetime.exits, window.synthesized, window.entered, window.refused
        );
        for _ in 0..Self::NAMED {
            let Some((code, count)) = (0..)
                .zip(&mut window.codes)
                .filter(|(_, count)| **count != 0)
                .max_by_key(|(_, count)| **count)
                .map(|(code, count)| (ExitCode::from_bits(code), core::mem::take(count)))
            else {
                break;
            };
            match code.reason() {
                Some(reason) => info!("nested:   {count} of {reason:?}"),
                None => info!("nested:   {count} of undocumented code {:#x}", code.bits()),
            }
        }
        if window.page_faults != 0 {
            info!("nested:   {} nested page faults", window.page_faults);
        }
        if window.others != 0 {
            info!("nested:   {} of other codes", window.others);
        }
        if window.unarmed != 0 {
            info!(
                "nested:   {} entries with an interrupt owed and nothing armed",
                window.unarmed
            );
        }
        if window.beyond_reach != 0 {
            info!(
                "nested:   {} nested page faults past what composed tables hold",
                window.beyond_reach
            );
        }
        let [described, handed, served] = window.faults;
        if described + handed + served + window.flush_points != 0 {
            info!(
                "nested:   on composed tables, {described} faults described, {handed} handed to \
                 the guest, {served} served here; {} flush points",
                window.flush_points
            );
        }
    }
}

impl Default for NestedCensus {
    fn default() -> Self {
        Self::new()
    }
}

/// How many exit codes have an intercept bit.
pub const INTERCEPTED_CODES: usize = 0xC0;

/// How many places an exit can go.
pub const OUTCOMES: usize = 3;

/// How many ways a nested page fault on composed tables is answered.
pub const FAULTED: usize = 3;

#[cfg(test)]
mod tests {
    //! The counts against what was recorded.

    use log::{LevelFilter, Log, Metadata, Record};
    use svm::ExitCode;

    use super::{Counts, FAULTED, INTERCEPTED_CODES, NestedCensus, OUTCOMES, Outcome};
    use crate::npf::Faulted;

    #[test]
    fn every_exit_is_counted_by_its_code_and_where_it_went() {
        let mut census = NestedCensus::new();
        census.exit(ExitCode::CPUID, Outcome::Reflected);
        census.exit(ExitCode::CPUID, Outcome::Answered);
        census.exit(ExitCode::NPF, Outcome::Answered);
        census.exit(ExitCode::INVALID, Outcome::Unanswered);
        let counts = census.lifetime();
        assert_eq!(counts.codes[0x72], 2, "CPUID");
        assert_eq!((counts.page_faults, counts.others), (1, 1));
        assert_eq!(counts.outcomes, [1, 2, 1]);
        assert_eq!(counts.exits, 4);
        if NestedCensus::WINDOW_ENABLED {
            assert_eq!(census.window, census.lifetime);
        } else {
            assert_eq!(census.window, Counts::ZERO);
        }
    }

    #[test]
    fn a_summary_starts_the_window_afresh_and_keeps_the_lifetime() {
        let mut census = NestedCensus::new();
        census.vmrun(true);
        census.flush_point();
        assert!(census.unarmed(), "the first is reported");
        assert!(!census.unarmed());
        assert!(census.beyond_reach(), "the first is reported");
        assert!(!census.beyond_reach());
        for _ in 0..NestedCensus::INTERVAL {
            census.exit(ExitCode::HLT, Outcome::Answered);
        }
        assert_eq!(census.window.exits, 0);
        assert_eq!(census.window.entered, 0);
        let lifetime = census.lifetime();
        assert_eq!(lifetime.exits, NestedCensus::INTERVAL);
        assert_eq!(lifetime.codes[0x78], NestedCensus::INTERVAL, "HLT");
        assert_eq!((lifetime.entered, lifetime.flush_points), (1, 1));
        assert_eq!((lifetime.unarmed, census.window.unarmed), (2, 0));
        assert_eq!((lifetime.beyond_reach, census.window.beyond_reach), (2, 0));
    }

    #[test]
    fn auxiliary_counts_survive_multiple_summary_intervals() {
        let mut census = NestedCensus::new();
        census.fault(&Faulted::Resolved);
        census.fault(&Faulted::Reflected);
        census.fault(&Faulted::Served(npt::Outcome::Refused));
        census.vmrun(true);
        census.vmrun(false);
        census.synthesized();
        census.flush_point();
        census.unarmed();
        census.beyond_reach();
        for _ in 0..2 * NestedCensus::INTERVAL {
            census.exit(ExitCode::NPF, Outcome::Answered);
        }
        let counts = census.lifetime();
        assert_eq!(counts.exits, 2 * NestedCensus::INTERVAL);
        assert_eq!(counts.page_faults, counts.exits);
        assert_eq!(counts.outcomes, [0, counts.exits, 0]);
        assert_eq!(counts.faults, [1, 1, 1]);
        assert_eq!(
            (counts.entered, counts.refused, counts.synthesized),
            (1, 1, 1)
        );
        assert_eq!(
            (counts.flush_points, counts.unarmed, counts.beyond_reach),
            (1, 1, 1)
        );
        assert_eq!(census.window, Counts::ZERO);
    }

    #[test]
    fn every_lifetime_counter_saturates_without_wrapping() {
        let saturated = Counts {
            exits: u64::MAX,
            codes: [u64::MAX; INTERCEPTED_CODES],
            page_faults: u64::MAX,
            others: u64::MAX,
            outcomes: [u64::MAX; OUTCOMES],
            synthesized: u64::MAX,
            entered: u64::MAX,
            refused: u64::MAX,
            faults: [u64::MAX; FAULTED],
            flush_points: u64::MAX,
            unarmed: u64::MAX,
            beyond_reach: u64::MAX,
        };
        let mut census = NestedCensus::new();
        census.lifetime = saturated;
        census.lifetime.codes[0x72] -= 1;
        census.lifetime.page_faults -= 1;
        census.lifetime.others -= 1;
        census.lifetime.outcomes.fill(u64::MAX - 1);
        census.lifetime.faults.fill(u64::MAX - 1);
        for _ in 0..2 {
            census.exit(ExitCode::CPUID, Outcome::Reflected);
            census.exit(ExitCode::NPF, Outcome::Answered);
            census.exit(ExitCode::INVALID, Outcome::Unanswered);
            census.fault(&Faulted::Resolved);
            census.fault(&Faulted::Reflected);
            census.fault(&Faulted::Served(npt::Outcome::Refused));
            census.vmrun(true);
            census.vmrun(false);
            census.synthesized();
            census.flush_point();
            assert!(!census.unarmed(), "saturation is not a first occurrence");
            assert!(
                !census.beyond_reach(),
                "saturation is not a first occurrence"
            );
        }
        assert_eq!(*census.lifetime(), saturated);
    }

    #[test]
    fn statically_disabled_windows_are_not_touched_even_when_due() {
        if !NestedCensus::WINDOW_ENABLED {
            let mut census = NestedCensus::new();
            census.window.exits = NestedCensus::INTERVAL;
            let window = census.window;
            for _ in 0..NestedCensus::INTERVAL {
                assert!(!census.exit(ExitCode::CPUID, Outcome::Answered));
                census.fault(&Faulted::Resolved);
                census.vmrun(true);
                census.vmrun(false);
                census.synthesized();
                census.flush_point();
                census.unarmed();
                census.beyond_reach();
            }
            assert_eq!(census.window, window);
            assert_eq!(census.lifetime().exits, NestedCensus::INTERVAL);
            assert_eq!(census.lifetime().faults, [NestedCensus::INTERVAL, 0, 0]);
        }
    }

    #[test]
    fn runtime_target_filter_withholds_summary_and_companion_diagnostics() {
        static LOGGER: Filtered = Filtered;
        log::set_logger(&LOGGER).expect("this is the only test installing a logger");
        let previous = log::max_level();
        log::set_max_level(LevelFilter::Info);
        let mut census = NestedCensus::new();
        for _ in 0..NestedCensus::INTERVAL {
            assert!(!census.exit(ExitCode::CPUID, Outcome::Answered));
        }
        assert_eq!(census.window, Counts::ZERO);
        assert_eq!(census.lifetime().exits, NestedCensus::INTERVAL);
        log::set_max_level(previous);
    }

    /// A logger whose level limit permits Info but whose target filter does
    /// not.
    struct Filtered;

    impl Log for Filtered {
        fn enabled(&self, _: &Metadata<'_>) -> bool {
            false
        }

        fn log(&self, record: &Record<'_>) {
            assert_ne!(
                record.target(),
                "nested::census",
                "a filtered summary must not be logged"
            );
        }

        fn flush(&self) {}
    }
}
