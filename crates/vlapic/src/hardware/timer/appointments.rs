//! The host's deadlines on one processor's timer, one for each thing that
//! wants one.
//!
//! A processor has one real timer, so what several parts of the host want of
//! it is merged: the timer counts towards the earliest of their deadlines, and
//! when one passes, only the part whose deadline it was is told.

/// Which part of the host a deadline is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostSource {
    /// The virtual TPM's scheduler.
    Vtpm,
    /// The USB host controllers' layer.
    Xhci,
    /// The exit loop, retrying an interrupt the legacy pin brought in that the
    /// guest's interrupt flag is holding shut.
    External,
    /// The exit loop, ending a monitored wait of its guest's on a processor
    /// whose own wait instruction keeps no time.
    Wait,
    /// The exit loop, bounding how long one guest run may last so that a guest
    /// that neither halts nor programs a timer cannot hold the processor past
    /// the preemption quantum.
    Preempt,
}

impl HostSource {
    /// Every source, in the order the watchdog prints outstanding deadlines.
    #[cfg(not(feature = "no-crash"))]
    pub const ALL: [Self; Self::COUNT] = [
        Self::Vtpm,
        Self::Xhci,
        Self::External,
        Self::Wait,
        Self::Preempt,
    ];

    /// How many sources there are.
    const COUNT: usize = 5;

    /// Its place among the deadlines.
    const fn index(self) -> usize {
        self as usize
    }

    /// Its bit among the sources that have a deadline due.
    pub(super) const fn bit(self) -> u8 {
        1 << self as u8
    }
}

/// The deadlines of one processor, at most one for each source.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Appointments {
    /// Each source's deadline, a moment on the timestamp counter.
    at: [Option<u64>; HostSource::COUNT],
}

impl Appointments {
    /// A source's outstanding physical-TSC deadline, without consuming it.
    #[cfg(not(feature = "no-crash"))]
    pub(super) const fn watchdog_deadline(&self, source: HostSource) -> Option<u64> {
        self.at[source.index()]
    }

    /// Sets `source`'s deadline, returning notifications earned before the
    /// replacement. Only an unexpired appointment can be cancelled.
    pub(super) fn set(&mut self, source: HostSource, deadline: Option<u64>, now: u64) -> u8 {
        let passed = self.pass(now);
        self.at[source.index()] = deadline;
        passed
    }

    /// The first of the deadlines.
    pub(super) fn earliest(&self) -> Option<u64> {
        self.at.iter().flatten().copied().min()
    }

    /// Takes off every deadline that is no later than `now`, answering the
    /// bits of the sources they were for.
    pub(super) fn pass(&mut self, now: u64) -> u8 {
        let mut passed = 0;
        for (index, at) in self.at.iter_mut().enumerate() {
            if at.is_some_and(|deadline| deadline <= now) {
                *at = None;
                passed |= 1 << index;
            }
        }
        passed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SOURCES: [HostSource; HostSource::COUNT] = [
        HostSource::Vtpm,
        HostSource::Xhci,
        HostSource::External,
        HostSource::Wait,
        HostSource::Preempt,
    ];

    #[test]
    fn nothing_is_set_at_first() {
        let mut deadlines = Appointments::default();
        assert_eq!(deadlines.earliest(), None);
        assert_eq!(deadlines.pass(u64::MAX), 0);
    }

    #[test]
    fn the_earliest_of_two_is_counted_towards() {
        let mut deadlines = Appointments::default();
        deadlines.set(HostSource::Vtpm, Some(500), 0);
        deadlines.set(HostSource::Xhci, Some(300), 0);
        assert_eq!(deadlines.earliest(), Some(300));
        deadlines.set(HostSource::Xhci, None, 0);
        assert_eq!(deadlines.earliest(), Some(500));
        deadlines.set(HostSource::Vtpm, None, 0);
        assert_eq!(deadlines.earliest(), None);
    }

    #[test]
    fn only_the_source_whose_deadline_passed_is_told() {
        let mut deadlines = Appointments::default();
        deadlines.set(HostSource::Vtpm, Some(500), 0);
        deadlines.set(HostSource::Xhci, Some(300), 0);
        assert_eq!(deadlines.pass(299), 0);
        assert_eq!(deadlines.pass(300), HostSource::Xhci.bit());
        assert_eq!(deadlines.earliest(), Some(500));
        assert_eq!(deadlines.pass(300), 0);
        assert_eq!(deadlines.pass(900), HostSource::Vtpm.bit());
        assert_eq!(deadlines.earliest(), None);
    }

    #[test]
    fn setting_a_source_again_replaces_its_deadline_only() {
        let mut deadlines = Appointments::default();
        deadlines.set(HostSource::Vtpm, Some(500), 0);
        deadlines.set(HostSource::Xhci, Some(300), 0);
        deadlines.set(HostSource::Xhci, Some(700), 0);
        assert_eq!(deadlines.earliest(), Some(500));
        assert_eq!(deadlines.pass(600), HostSource::Vtpm.bit());
        assert_eq!(deadlines.pass(700), HostSource::Xhci.bit());
    }

    #[test]
    fn bits_are_distinct() {
        let all = SOURCES.iter().fold(0, |all, source| all | source.bit());
        assert_eq!(all.count_ones() as usize, HostSource::COUNT);
    }

    #[test]
    fn replacing_or_cancelling_an_elapsed_deadline_preserves_its_notification() {
        for replacement in [None, Some(900)] {
            let mut deadlines = Appointments::default();
            deadlines.set(HostSource::Wait, Some(500), 0);
            deadlines.set(HostSource::External, Some(700), 0);
            assert_eq!(
                deadlines.set(HostSource::Wait, replacement, 500),
                HostSource::Wait.bit()
            );
            assert_eq!(deadlines.pass(500), 0);
            assert_eq!(deadlines.pass(700), HostSource::External.bit());
            assert_eq!(
                deadlines.pass(900),
                if replacement.is_some() {
                    HostSource::Wait.bit()
                } else {
                    0
                }
            );
        }
    }

    #[test]
    fn replacement_publishes_all_elapsed_sources_but_not_unexpired_ones() {
        let mut deadlines = Appointments::default();
        deadlines.set(HostSource::Vtpm, Some(100), 0);
        deadlines.set(HostSource::Xhci, Some(200), 0);
        deadlines.set(HostSource::External, Some(300), 0);
        assert_eq!(
            deadlines.set(HostSource::Wait, Some(400), 200),
            HostSource::Vtpm.bit() | HostSource::Xhci.bit()
        );
        assert_eq!(deadlines.earliest(), Some(300));
        assert_eq!(deadlines.set(HostSource::External, None, 299), 0);
        assert_eq!(deadlines.earliest(), Some(400));
    }

    mod props {
        use proptest::prelude::*;

        use super::*;

        /// A step against the deadlines of one processor.
        #[derive(Clone, Copy, Debug)]
        enum Step {
            Set(usize, Option<u64>),
            Pass(u64),
        }

        fn step() -> impl Strategy<Value = Step> {
            prop_oneof![
                (0..HostSource::COUNT, proptest::option::of(0..1000_u64))
                    .prop_map(|(source, at)| Step::Set(source, at)),
                (0..1000_u64).prop_map(Step::Pass),
            ]
        }

        proptest! {
            /// However the sources set and re-set their deadlines and time
            /// passes, the earliest is the least of those standing, each
            /// source is told of its own deadline passing exactly once, and
            /// never of another's.
            #[test]
            fn follows_a_model_of_independent_deadlines(steps in proptest::collection::vec(step(), 0..64)) {
                let mut deadlines = Appointments::default();
                let mut model = [None::<u64>; HostSource::COUNT];
                for step in steps {
                    match step {
                        Step::Set(source, at) => {
                            let mut expected = 0;
                            for (index, old) in model.iter_mut().enumerate() {
                                if *old == Some(0) {
                                    *old = None;
                                    expected |= SOURCES[index].bit();
                                }
                            }
                            prop_assert_eq!(deadlines.set(SOURCES[source], at, 0), expected);
                            model[source] = at;
                        }
                        Step::Pass(now) => {
                            let mut expected = 0;
                            for (index, at) in model.iter_mut().enumerate() {
                                if at.is_some_and(|deadline| deadline <= now) {
                                    *at = None;
                                    expected |= SOURCES[index].bit();
                                }
                            }
                            prop_assert_eq!(deadlines.pass(now), expected);
                        }
                    }
                    prop_assert_eq!(deadlines.earliest(), model.iter().flatten().copied().min());
                }
            }
        }
    }
}
