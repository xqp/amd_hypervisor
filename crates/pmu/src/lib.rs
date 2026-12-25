//! The guest's performance counters, shadowed for it.
//!
//! The guest is given the machine's core counters, its global control and
//! status registers and its retired-instructions counter, and counts on them
//! what it would count on a machine of its own: nothing of this hypervisor,
//! everything of the guest and of the guests it runs. The selects and the
//! global control the guest writes are kept as written and read back as
//! written; the machine is given them qualified to its guest mode, which is
//! where every level of guest runs, and which level counts is chosen by
//! enabling the counters at each entry — so the guest's host-only and
//! guest-only qualifiers divide the guest from its guests as the guest means
//! them, rather than as the processor would read them. How, and where the
//! counters are kept while it happens, is the `state` module's.
//!
//! A read-only retired-instructions counter stays native and includes host
//! instructions. The programmable counters retain their guest qualifiers.
//!
//! # What the rest of the hypervisor calls
//!
//! - [`install`] once and [`claim`] on every processor, before its first entry,
//!   and [`intercepted`] for the registers the guest's accesses must exit on.
//! - [`entering`] as the last thing before every entry, and [`exited`] as the
//!   first thing after every exit.
//! - [`read_msr`] and [`write_msr`] for the registers [`claims`] says are
//!   answered here, whichever level of guest accessed them: a guest that
//!   intercepts them for its guest answers its guest's accesses itself.
//! - [`reset`] for a guest being reset.
//! - [`quiet`] around anything this hypervisor runs as a guest of its own.

#![no_std]

extern crate alloc;

mod block;
mod hardware;
mod machine;
mod selector;
mod state;

use alloc::boxed::Box;
use core::sync::atomic::{AtomicBool, Ordering};

use cpu::CpuError;
use spin::{Mutex, Once};
use vcpu::Vcpu;

use crate::{
    hardware::Register,
    machine::{Machine, machine},
    selector::Selector,
    state::Pmu,
};
pub use crate::{selector::Level, state::Fault};

/// Whether the guest's performance counters are virtualized.
///
/// False in a pass-through image and in a boot that chose to go without: no
/// PMU entry point may probe, claim or temporarily silence the machine's
/// counters then.
#[inline]
#[must_use]
pub fn enabled() -> bool {
    config::pmu()
}

/// Every processor's counters, by roster position.
static PMUS: Once<Box<[Slot]>> = Once::new();

/// One processor's protected counters and whether an exit has work in them.
///
/// Only that processor configures them, before its guest next runs. Publishing
/// under the mutex lets an exit with nothing to take in avoid the lock without
/// bypassing any operation that could change that.
struct Slot {
    state: Mutex<Option<Pmu>>,
    holding: AtomicBool,
}

impl Slot {
    /// An unclaimed processor with nothing to take in at an exit.
    const fn new() -> Self {
        Self {
            state: Mutex::new(None),
            holding: AtomicBool::new(false),
        }
    }

    /// Publishes whether an exit has anything to take in, before releasing
    /// protected state.
    fn publish(&self, pmu: &Pmu) {
        let holding = pmu.holding();
        if self.holding.load(Ordering::Relaxed) != holding {
            self.holding.store(holding, Ordering::Release);
        }
    }

    /// Runs protected work, or returns without touching the mutex where the
    /// published state says an exit has nothing to take in.
    #[inline]
    fn if_holding<R>(&self, act: impl FnOnce(&mut Pmu, &Machine) -> R) -> Option<R> {
        if self.holding.load(Ordering::Acquire) {
            self.locked(act)
        } else {
            None
        }
    }

    /// Keeps the locked frame off the exit path that has nothing to take in.
    #[inline(never)]
    fn locked<R>(&self, act: impl FnOnce(&mut Pmu, &Machine) -> R) -> Option<R> {
        let mut held = self.state.lock();
        held.as_mut().map(|pmu| {
            let ran = act(pmu, machine());
            self.publish(pmu);
            ran
        })
    }
}

/// Makes room for every processor's counters, and reads what the machine's
/// are.
///
/// # Errors
///
/// [`CpuError`] if the roster of processors has not been read.
pub fn install() -> Result<(), CpuError> {
    if !enabled() {
        return Ok(());
    }
    let count = cpu::roster()?.count();
    machine();
    PMUS.call_once(|| (0..count).map(|_| Slot::new()).collect());
    Ok(())
}

/// Takes over this processor's counters for its guest.
///
/// Called before the processor first enters the guest.
pub fn claim() {
    if let Some(slot) = slot() {
        let mut held = slot.state.lock();
        let pmu = Pmu::claim(machine());
        slot.publish(&pmu);
        *held = Some(pmu);
    }
}

/// The registers whose every access by the guest is answered here.
pub fn intercepted() -> impl Iterator<Item = u32> {
    enabled()
        .then(|| state::intercepted(machine()))
        .into_iter()
        .flatten()
}

/// Whether `msr` is one of them.
#[must_use]
pub fn claims(msr: u32) -> bool {
    enabled() && state::claims(msr, machine)
}

/// What the guest reads from `msr`.
///
/// # Errors
///
/// [`Fault`] where the machine refuses the read.
pub fn read_msr(msr: u32) -> Result<u64, Fault> {
    with(|pmu, machine| pmu.read(machine, msr)).unwrap_or(Err(Fault))
}

/// What the guest `vcpu` exited from writing `value` to `msr` does.
///
/// # Errors
///
/// [`Fault`] where the machine refuses the value.
pub fn write_msr(vcpu: &mut Vcpu, msr: u32, value: u64) -> Result<(), Fault> {
    with(|pmu, machine| pmu.write(machine, vcpu, msr, value)).unwrap_or(Err(Fault))
}

/// Prepares the entry `vcpu` is about to make, for a guest whose own
/// virtualization extension is enabled where `svme` says and whose block the
/// interrupt acceleration drives where `accelerated` says.
pub fn entering(vcpu: &mut Vcpu, svme: bool, accelerated: bool) {
    with(|pmu, machine| pmu.entering(machine, vcpu, svme, accelerated));
}

/// Takes in an exit of the guest.
#[inline]
pub fn exited() {
    if let Some(slot) = slot() {
        slot.if_holding(Pmu::exited);
    }
}

/// Takes in the reset of the guest `vcpu` runs.
pub fn reset(vcpu: &mut Vcpu) {
    with(|pmu, machine| pmu.reset(machine, vcpu));
}

/// Runs `run` with nothing counting, for something this hypervisor runs as a
/// guest of its own: to the counters that is guest mode, and none of it is the
/// guest's.
///
/// Whatever the counters are armed with is put back as it was, so this asks
/// nothing of where they are. A pass-through image runs `run` without any
/// access to the counters.
pub fn quiet<R>(run: impl FnOnce() -> R) -> R {
    if !enabled() {
        return run();
    }
    let machine = machine();
    if machine.global() {
        let kept = hardware::read(machine, Register::GlobalControl);
        if kept == 0 {
            return run();
        }
        hardware::write(machine, Register::GlobalControl, 0);
        let ran = run();
        hardware::write(machine, Register::GlobalControl, kept);
        return ran;
    }
    let kept: [Selector; machine::COUNTERS] = core::array::from_fn(|index| {
        Selector::from_bits(if index < machine.counters {
            hardware::read(machine, Register::Select(index))
        } else {
            0
        })
    });
    let counting = || {
        kept.into_iter()
            .enumerate()
            .filter(|(_, select)| select.enabled())
    };
    for (index, select) in counting() {
        hardware::write(
            machine,
            Register::Select(index),
            select.with_enabled(false).into_bits(),
        );
    }
    let ran = run();
    for (index, select) in counting() {
        hardware::write(machine, Register::Select(index), select.into_bits());
    }
    ran
}

/// Runs `act` on this processor's counters, or answers `None` where they have
/// not been claimed.
fn with<R>(act: impl FnOnce(&mut Pmu, &Machine) -> R) -> Option<R> {
    slot()?.locked(act)
}

/// This processor's counters.
fn slot() -> Option<&'static Slot> {
    if !enabled() {
        return None;
    }
    let slots = PMUS.get()?;
    // SAFETY: nothing reaches this before the processor has attached — a guest
    // cannot be entered until bring-up is past that point — so this
    // processor's `GS` base points at its own block.
    let index = unsafe { cpu::current() }.index();
    slots.get(index.get())
}

#[cfg(test)]
mod tests {
    //! Policy and uninstalled entry points must not reach CPU or counter state.

    use super::{
        Fault, PMUS, Slot, claim, claims, enabled, install, intercepted, quiet, read_msr, with,
    };

    #[test]
    fn an_exit_with_nothing_to_take_in_returns_without_acquiring_even_a_held_mutex() {
        let slot = Slot::new();
        let _held = slot.state.lock();
        assert_eq!(
            slot.if_holding(|_, _| panic!("an exit with nothing to take in was called")),
            None::<()>
        );
    }

    #[test]
    fn an_uninstalled_pmu_never_looks_up_a_cpu_slot() {
        assert!(PMUS.get().is_none());
        assert_eq!(
            with(|_, _| panic!("an uninstalled PMU ran accounting")),
            None::<()>
        );
        claim();
        assert_eq!(read_msr(crate::hardware::GLOBAL_CONTROL), Err(Fault));
    }

    #[test]
    fn passthrough_policy_never_initializes_or_quiets_counters() {
        if enabled() {
            return;
        }
        assert_eq!(install(), Ok(()));
        assert_eq!(intercepted().next(), None);
        for msr in [
            crate::hardware::LEGACY_SELECT,
            crate::hardware::EXTENDED_SELECT,
            crate::hardware::GLOBAL_CONTROL,
            crate::hardware::HARDWARE_CONFIGURATION,
            0xC000_0080,
        ] {
            assert!(!claims(msr));
        }
        let mut ran = 0;
        assert_eq!(
            quiet(|| {
                ran += 1;
                7
            }),
            7
        );
        assert_eq!(ran, 1);
        assert!(PMUS.get().is_none());
    }
}
