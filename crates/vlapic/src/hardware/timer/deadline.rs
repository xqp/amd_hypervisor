//! The timestamp-counter deadline, which is an appointment rather than a count.
//!
//! Nothing about it is mirrored in this crate. Hardware clears the register
//! when the deadline fires, and nothing about that expiry is visible anywhere
//! else, so a software copy would go stale exactly once per expiry and would
//! then be re-armed by the next reconfiguration — firing immediately, from a
//! moment already in the past. While a deadline of the host's holds the real
//! timer, the guest's deadline is kept by the software timer instead, which
//! clears it as it fires just as hardware would.
//!
//! The guest's timestamp counter is offset from the host's by its control
//! block, so a deadline is translated on the way in and out by the face that
//! carries it. An offset change rebases the armed deadline here, before the new
//! offset is published, so an absolute appointment stays the same guest-visible
//! number. If the adjusted guest timestamp has reached it, a nonzero
//! already-due physical value is used instead of letting offset subtraction
//! wrap it into the distant future.
//!
//! # A deadline that is no longer in the future is not rebased
//!
//! Because rebasing it would re-arm an appointment hardware has already kept.
//! The register is read, modified and written, and hardware clears it in the
//! middle of that of its own accord — masking host interrupts delays the
//! *handler*, not the expiry — so an appointment that has come due between the
//! read and the write would be written back as a moment in the past, which
//! hardware answers by firing again at once. The guest would take two
//! interrupts for one deadline.
//!
//! So the timestamp is read as well, and a deadline at or before it is left
//! exactly as hardware has it: zero if the expiry has already happened, and the
//! moment it is about to happen at otherwise. Either way the guest is owed one
//! interrupt and gets one. What is left is the few dozen cycles between that
//! comparison and the write, which no ordering of a read-modify-write against a
//! register hardware also writes can close.

use x86_64::instructions::interrupts;

use crate::{
    VlapicError,
    hardware::{
        sources::{self, Refusal},
        timer::host::keeping,
    },
    machine::current,
    registers::{
        Vlapic,
        lvt::{Entry, TimerMode},
    },
};

/// Keeps an armed timestamp-counter deadline fixed while the guest's timestamp
/// offset changes.
///
/// The old offset recovers the guest's absolute deadline; the new one decides
/// whether it is now due before translating it back to physical time.
/// Counting timers and disarmed deadline timers are unchanged.
/// A backend failure is latched to prevent further guest entry.
///
/// # Errors
///
/// [`VlapicError::NotInstalled`] before [`crate::install`],
/// [`VlapicError::NoLapic`] on a processor with no controller, or
/// [`VlapicError::Apic`] if the physical deadline cannot be read or rewritten.
pub fn adjust_deadline(old_offset: u64, new_offset: u64) -> Result<(), VlapicError> {
    if old_offset == new_offset {
        return Ok(());
    }
    Ok(rebase(current()?, old_offset, new_offset)?)
}

/// Arms this processor's timer at the deadline the guest just wrote.
///
/// The deadline is already in the physical timestamp domain, translated by the
/// face that carried it, and which timer it belongs to is the timer of
/// whichever processor is executing this — which is the processor whose guest
/// wrote it, and so the processor whose controller `vlapic` is.
///
/// A refusal is reported here, once per controller, because the guest's own
/// write has already succeeded and the architecture has no bit for an
/// appointment its controller declined to keep. The answer is returned as well,
/// for the one caller with something of its own to say about it, and the
/// failure is latched to prevent further guest entry.
///
/// # Errors
///
/// Whatever the controller refused: a processor without the mode, or a timer
/// that is counting rather than waiting for a deadline — where the architecture
/// ignores the write, so an appointment reported as made would be one nobody is
/// keeping.
pub(crate) fn arm_deadline(vlapic: &Vlapic, deadline: u64) -> Result<(), apic::ApicError> {
    let armed = keeping(vlapic, |timer| {
        #[cfg(not(feature = "no-crash"))]
        let old = timer.deadline().ok();
        let result = timer.set_deadline(deadline);
        #[cfg(not(feature = "no-crash"))]
        {
            use super::record::DeadlineStage;
            use crate::trace::{Event, Kind, Sticky};
            vlapic.record(
                Event::new(
                    Kind::DeadlineWrite,
                    [
                        None,
                        None,
                        Some(deadline),
                        old,
                        timer.deadline().ok(),
                        Some(u64::from(result.is_ok())),
                        Some(u64::from(vlapic.lvt(Entry::Timer).into_bits())),
                        Some(DeadlineStage::Program as u64),
                    ],
                )
                .retain(if result.is_ok() {
                    Sticky::TimerProgram
                } else {
                    Sticky::TimerFailure
                }),
            );
        }
        result
    })
    .and_then(|armed| armed);
    if let Err(error) = armed {
        super::host::failed(vlapic);
        #[cfg(not(feature = "no-crash"))]
        super::record::failure(vlapic, error);
        sources::refused(vlapic, Entry::Timer, Refusal::Hardware(error));
    }
    armed
}

/// Translates a guest deadline into the physical timestamp domain.
///
/// Zero is an explicit stop. A nonzero deadline at or before the current guest
/// timestamp is due, even when subtracting the offset would wrap it into the
/// physical future. Future deadlines retain wrapping offset arithmetic.
/// Physical zero also means stop, so an armed deadline that translates to it
/// uses the earliest nonzero timestamp instead.
pub(crate) const fn physical_deadline(guest: u64, offset: u64, now: u64) -> u64 {
    if guest == 0 {
        return 0;
    }
    if guest <= now.wrapping_add(offset) {
        return EARLIEST_DEADLINE;
    }
    let physical = guest.wrapping_sub(offset);
    if physical == 0 {
        EARLIEST_DEADLINE
    } else {
        physical
    }
}

/// Rebases an armed physical deadline across a guest timestamp-offset change.
///
/// The deadline keeps the same guest-visible absolute value unless the new
/// guest timestamp has reached it, in which case it becomes immediately due.
/// A disarmed deadline and every counting mode have nothing to rebase.
///
/// # Errors
///
/// The error returned by the physical controller if its timer cannot be read or
/// rewritten.
fn rebase(vlapic: &Vlapic, old_offset: u64, new_offset: u64) -> Result<(), apic::ApicError> {
    if old_offset == new_offset || vlapic.timer_mode() != Some(TimerMode::Deadline) {
        return Ok(());
    }
    let rebased = interrupts::without_interrupts(|| {
        keeping(vlapic, |timer| {
            let deadline = timer.deadline()?;
            let Some(rebased) =
                rebased_deadline(deadline, old_offset, new_offset, processor::timestamp())
            else {
                return Ok(());
            };
            let result = timer.set_deadline(rebased);
            #[cfg(not(feature = "no-crash"))]
            {
                use super::record::DeadlineStage;
                use crate::trace::{Event, Kind, Sticky};
                vlapic.record(
                    Event::new(
                        Kind::DeadlineWrite,
                        [
                            Some(deadline.wrapping_add(old_offset)),
                            Some(new_offset),
                            Some(rebased),
                            Some(deadline),
                            timer.deadline().ok(),
                            Some(u64::from(result.is_ok())),
                            Some(u64::from(vlapic.lvt(Entry::Timer).into_bits())),
                            Some(DeadlineStage::Rebase as u64),
                        ],
                    )
                    .retain(if result.is_ok() {
                        Sticky::TimerProgram
                    } else {
                        Sticky::TimerFailure
                    }),
                );
            }
            result
        })
        .and_then(|rebased| rebased)
    });
    if let Err(error) = rebased {
        super::host::failed(vlapic);
        #[cfg(not(feature = "no-crash"))]
        super::record::failure(vlapic, error);
        #[cfg(feature = "no-crash")]
        let _ = error;
    }
    rebased
}

/// The replacement deadline, or no write when it must be left alone.
///
/// Two things it may not be. Zero is not a deadline at all: it is how the
/// architecture spells a disarmed timer, and it is what hardware leaves behind
/// an expiry. And a deadline at or before the counter's current value is an
/// appointment hardware is keeping or has kept — writing it back a fixed amount
/// earlier would re-arm one that has already been kept, and hardware answers a
/// deadline in the past by firing at once, so the guest would take two
/// interrupts for one appointment.
///
/// What is left is the few dozen cycles between this comparison and the write,
/// which no ordering of a read-modify-write against a register hardware also
/// writes can close.
const fn rebased_deadline(
    deadline: u64,
    old_offset: u64,
    new_offset: u64,
    now: u64,
) -> Option<u64> {
    if old_offset == new_offset || deadline == 0 || deadline <= now {
        return None;
    }
    let guest = deadline.wrapping_add(old_offset);
    // The physical timer is armed even if its nonzero surrogate for physical
    // zero wraps to guest zero. An offset change is not an explicit stop.
    Some(if guest == 0 {
        EARLIEST_DEADLINE
    } else {
        physical_deadline(guest, new_offset, now)
    })
}

/// The earliest armed physical timestamp: zero would disarm the timer.
const EARLIEST_DEADLINE: u64 = 1;

#[cfg(test)]
mod tests {
    //! Deadline-domain conversion and its effect on the software keeper.

    use apic::{Divisor, TimerMode as HardwareMode};
    use clock::Frequency;
    use descriptors::Vector;

    use super::{physical_deadline, rebased_deadline};
    use crate::hardware::timer::software::{
        Captured, Expiry, HandBack, Plan, Rates, Restart, Software, plan,
    };

    #[test]
    fn deadline_rebasing_moves_opposite_to_the_offset() {
        assert_eq!(rebased_deadline(0x2000, 0, 0x300, 100), Some(0x1D00));
        assert_eq!(rebased_deadline(0x100, 0, u64::MAX, 100), Some(0x101));
        assert_eq!(rebased_deadline(0x2000, 0x300, 0, 100), Some(0x2300));
        assert_eq!(
            rebased_deadline(u64::MAX - 49, 0, 1 << 63, 100),
            Some((1 << 63) - 50)
        );
    }

    #[test]
    fn a_forward_offset_makes_a_newly_due_deadline_immediate() {
        for deadline in [200, 300, 350, 400] {
            assert_eq!(rebased_deadline(deadline, 0, 300, 100), Some(1));
        }
    }

    #[test]
    fn the_same_wrapping_adjustment_can_leave_a_deadline_due_or_future() {
        let old_offset = u64::MAX - 249;
        let new_offset = 50_u64;
        assert_eq!(new_offset.wrapping_sub(old_offset), 300);
        assert_eq!(rebased_deadline(200, 0, 300, 100), Some(1));
        assert_eq!(
            rebased_deadline(200, old_offset, new_offset, 100),
            Some(u64::MAX - 99)
        );
    }

    #[test]
    fn backward_offsets_preserve_the_absolute_guest_deadline() {
        for (old_offset, new_offset, expected) in
            [(300, 0, 1500), (0, u64::MAX - 299, 1500), (300, 100, 1400)]
        {
            let rebased =
                rebased_deadline(1200, old_offset, new_offset, 1000).expect("still future");
            assert_eq!(rebased, expected);
            assert_eq!(
                rebased.wrapping_add(new_offset),
                1200_u64.wrapping_add(old_offset)
            );
        }
    }

    #[test]
    fn a_deadline_that_is_no_longer_in_the_future_is_not_rebased() {
        const NOW: u64 = 0x1_0000;
        for new_offset in [300, u64::MAX - 299] {
            for deadline in [0, NOW - 1, NOW] {
                assert_eq!(rebased_deadline(deadline, 0, new_offset, NOW), None);
            }
            assert_eq!(rebased_deadline(0, 0, new_offset, 0), None);
        }
    }

    #[test]
    fn an_unchanged_offset_does_not_rearm_the_deadline() {
        for offset in [0, 300, u64::MAX] {
            assert_eq!(rebased_deadline(200, offset, offset, 100), None);
        }
    }

    #[test]
    fn rebasing_an_armed_timer_never_writes_the_disarm_value() {
        assert_eq!(rebased_deadline(0x1234, 0, 0x1234, 100), Some(1));
        assert_eq!(rebased_deadline(1, u64::MAX, 0, 0), Some(1));
    }

    #[test]
    fn software_consumes_newly_due_writes_and_rebases_once() {
        const NOW: u64 = 100;
        for delivery in [None, Some(VECTOR)] {
            for deadline in [200, 300, 350, 400] {
                for (old, translated) in [
                    (0, physical_deadline(deadline, 300, NOW)),
                    (
                        deadline,
                        rebased_deadline(deadline, 0, 300, NOW).expect("armed and future"),
                    ),
                ] {
                    let timer = software(old, NOW, delivery);
                    assert_eq!(timer.catch_up(NOW, rates()), None);
                    timer.set_deadline(translated).expect("deadline mode");
                    assert_eq!(timer.next(rates()), Some(1));
                    assert_eq!(
                        timer.catch_up(NOW, rates()),
                        Some(delivery.map_or(Expiry::Masked, Expiry::Delivers))
                    );
                    assert_eq!(timer.catch_up(NOW, rates()), None);
                    assert_eq!((timer.deadline(), timer.next(rates())), (0, None));
                    assert_eq!(
                        timer.hand_back(NOW, rates(), false),
                        HandBack::Now(Restart::Stopped)
                    );
                    assert_eq!(
                        plan(Some(NOW + 1000), &timer, NOW, rates(), false, false),
                        Plan::Arm(NOW + 1000)
                    );
                }
            }
        }
    }

    #[test]
    fn software_waits_for_the_deadline_after_a_backward_offset() {
        const NOW: u64 = 1000;
        let timer = software(1200, NOW, Some(VECTOR));
        let rebased =
            rebased_deadline(timer.deadline(), 0, u64::MAX - 299, NOW).expect("future deadline");
        timer.set_deadline(rebased).expect("deadline mode");
        assert_eq!(timer.next(rates()), Some(1500));
        assert_eq!(
            plan(Some(1400), &timer, NOW, rates(), false, false),
            Plan::Arm(1400)
        );
        assert_eq!(
            timer.hand_back(NOW, rates(), false),
            HandBack::Now(Restart::Deadline(1500))
        );
        assert_eq!(timer.catch_up(1499, rates()), None);
        assert_eq!(
            timer.catch_up(1500, rates()),
            Some(Expiry::Delivers(VECTOR))
        );
        assert_eq!(timer.catch_up(1500, rates()), None);
    }

    #[test]
    fn software_keeps_a_legitimate_wrapped_rebase_in_the_future() {
        const NOW: u64 = 100;
        let timer = software(200, NOW, Some(VECTOR));
        let rebased =
            rebased_deadline(timer.deadline(), u64::MAX - 249, 50, NOW).expect("future deadline");
        timer.set_deadline(rebased).expect("deadline mode");
        assert_eq!(timer.next(rates()), Some(u64::MAX - 99));
        assert_eq!(timer.catch_up(NOW, rates()), None);
    }

    #[test]
    fn a_zero_write_stops_the_software_timer_without_an_expiry() {
        const NOW: u64 = 100;
        let timer = software(200, NOW, Some(VECTOR));
        timer
            .set_deadline(physical_deadline(0, 300, NOW))
            .expect("deadline mode");
        assert_eq!(timer.catch_up(NOW, rates()), None);
        assert_eq!((timer.deadline(), timer.next(rates())), (0, None));
    }

    /// A guest timer already in deadline mode.
    fn software(deadline: u64, now: u64, delivery: Option<Vector>) -> Software {
        Software::captured(
            Captured {
                mode: HardwareMode::Deadline,
                delivery,
                divisor: Divisor::By1,
                initial: 0,
                remaining: 0,
                deadline,
            },
            now,
            rates(),
        )
    }

    /// Rates are required by the keeper but do not change absolute deadlines.
    fn rates() -> Rates {
        Rates {
            timestamp: Frequency::from_hz(3_000_000_000).expect("nonzero rate"),
            timer: Frequency::from_hz(100_000_000).expect("nonzero rate"),
        }
    }

    /// A guest timer vector.
    const VECTOR: Vector = Vector::new(0x30);
}
