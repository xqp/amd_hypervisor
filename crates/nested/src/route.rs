//! Whose exit an exit of a guest's own guest is.
//!
//! When the guest's guest stops, one of two hypervisors owes it an answer. The
//! guest asked for some exits by setting intercepts in the control block it
//! built, and those it must be handed, as though the processor had stopped its
//! guest and returned to it. Others this hypervisor keeps whatever the guest
//! asked — the physical interrupts are this machine's, not the guest's — and a
//! few depend on more than whether the guest asked for them.
//!
//! # One bit test
//!
//! Every exit code below `0xC0` is the position of its own intercept in the
//! control block's six intercept vectors laid end to end, so the intercepts the
//! guest asked for already are a bitmap over exit codes. [`compose`] turns that
//! bitmap, once per entry into the guest's guest, into a [`Route`]: the codes
//! that go to the guest outright, and the codes that need a closer look. An
//! exit is then decided by [`route`] with two loads from one cache line and a
//! bit test, before any other work is done for it. Codes from `0xC0` up have no
//! intercept bit, and every one of them needs a closer look.
//!
//! The same composition says which intercepts the processor runs the guest's
//! guest with: the guest's own, less what this hypervisor answers in software
//! or does not offer, plus what this hypervisor cannot run any guest without.

use bitflags::bitflags;
use descriptors::Vector;
use svm::{ExitCode, intercept::InterceptBitmap};

/// Exits this hypervisor always handles itself, whatever the guest asked.
///
/// Physical interrupts, non-maskable interrupts, system-management interrupts
/// and `INIT` belong to the machine rather than to any guest. Whether the guest
/// is owed one of its own is decided separately, when its guest is next
/// entered.
pub const L0_OWNED: InterceptBitmap =
    codes([ExitCode::INTR, ExitCode::NMI, ExitCode::SMI, ExitCode::INIT]);

/// Exits whose owner depends on more than whether the guest asked for them.
///
/// The virtual-interrupt window and `IRET`, which this hypervisor arms for
/// itself while it is delivering to the guest's guest on the guest's behalf;
/// `HLT`, which this hypervisor intercepts in any case and may have to turn
/// into a different exit; `MWAIT` and `MWAITX`, whose exit the guest may have
/// asked for only where its guest's monitor would have let it wait, which only
/// this hypervisor knows; the register accesses, which turn on the guest's own
/// permission map; the writes of `CR3`, which this hypervisor may intercept to
/// see the address spaces the guest's guest loads and so has to perform where
/// the guest did not ask for them; and the virtualization instructions, which
/// this hypervisor always intercepts and must emulate where the guest did not
/// ask for them.
pub const CONDITIONAL: InterceptBitmap = codes([
    ExitCode::VINTR,
    ExitCode::IRET,
    ExitCode::HLT,
    ExitCode::MWAIT,
    ExitCode::INVLPGA,
    ExitCode::MSR,
    ExitCode::IOIO,
    ExitCode::VMMCALL,
    ExitCode::VMLOAD,
    ExitCode::VMSAVE,
    ExitCode::STGI,
    ExitCode::CLGI,
    ExitCode::SKINIT,
    CR3_WRITE,
]);

/// Writes of the page-table base register, which this hypervisor intercepts
/// while it follows the address spaces the guest's guest loads.
pub const ADDRESS_SPACE_LOADS: InterceptBitmap = codes([CR3_WRITE]);

/// `#DB` and `DR0`–`DR7` reads/writes intercepted while hardware-breakpoint
/// kprobes are armed in L0.
pub const KPROBE_INTERCEPTS: InterceptBitmap = codes([
    exception(1),
    ExitCode::read_debug_register(0),
    ExitCode::read_debug_register(1),
    ExitCode::read_debug_register(2),
    ExitCode::read_debug_register(3),
    ExitCode::read_debug_register(4),
    ExitCode::read_debug_register(5),
    ExitCode::read_debug_register(6),
    ExitCode::read_debug_register(7),
    ExitCode::write_debug_register(0),
    ExitCode::write_debug_register(1),
    ExitCode::write_debug_register(2),
    ExitCode::write_debug_register(3),
    ExitCode::write_debug_register(4),
    ExitCode::write_debug_register(5),
    ExitCode::write_debug_register(6),
    ExitCode::write_debug_register(7),
]);

/// Reads and writes of the task-priority register, which need a closer look
/// whenever the guest's guest runs without virtualized interrupt masking.
///
/// Without it the guest's guest's task priority is the guest's own, which
/// lives in the guest's emulated interrupt controller — so the processor is
/// made to intercept both and this hypervisor answers whichever the guest did
/// not ask for.
pub const CR8_ACCESS: InterceptBitmap = codes([
    ExitCode::read_control_register(CR8),
    ExitCode::write_control_register(CR8),
]);

/// The intercepts of the guest's that this hypervisor honours at all.
///
/// Everything else is masked: it belongs to a feature the guest is not told
/// of, or its effect is one the architecture leaves undefined — the
/// non-maskable-interrupt and coprocessor-overrun exception vectors, the
/// extended feature register's write trap, the bus-lock and idle-halt
/// intercepts, and the positions no exit is defined for.
pub const ACCEPTED: InterceptBitmap = span(
    ExitCode::read_control_register(0),
    ExitCode::write_debug_register(15),
)
.union(
    span(exception(0), ExitCode::SHUTDOWN)
        .difference(codes([exception(NMI_VECTOR), exception(OVERRUN_VECTOR)])),
)
.union(span(ExitCode::VMRUN, ExitCode::RDPRU))
.union(span(ExitCode::INVLPGB, ExitCode::MCOMMIT));

/// The broadcast-invalidation wait, honoured only where the guest is told it
/// may control broadcast invalidation.
pub const TLBSYNC: InterceptBitmap = codes([ExitCode::TLBSYNC]);

/// Intercepts the guest may ask for that the processor never runs its guest
/// with.
///
/// The guest's own system-management interrupts and `INIT`s are this
/// hypervisor's to synthesize, because the physical ones are the machine's —
/// the processor intercepts neither for the guest either.
pub const STRIPPED: InterceptBitmap = codes([ExitCode::SMI, ExitCode::INIT]);

/// Intercepts the processor always runs the guest's guest with, whatever the
/// guest asked.
///
/// Each is either the machine's — its interrupts, a shutdown that would stop
/// the physical processor, the processor identity that must not show more than
/// the guest is shown — or an instruction whose unintercepted effect would
/// reach past the guest: the virtualization instructions name physical
/// addresses and identifiers that are this hypervisor's, `HLT` would halt the
/// physical processor, `MONITOR` and `MWAIT` would sleep it where nothing the
/// guest is owed could wake it, and the register permission map is what keeps
/// the guest's guest away from the registers this hypervisor answers for the
/// guest. `VMRUN` the architecture requires of every block it runs.
///
/// `MONITORX` and `MWAITX` exit through the same two intercepts.
pub const L0_REQUIRED: InterceptBitmap = codes([
    ExitCode::INTR,
    ExitCode::NMI,
    ExitCode::CPUID,
    ExitCode::HLT,
    ExitCode::MONITOR,
    ExitCode::MWAIT,
    ExitCode::INVLPGA,
    ExitCode::MSR,
    ExitCode::SHUTDOWN,
    ExitCode::VMRUN,
    ExitCode::VMMCALL,
    ExitCode::VMLOAD,
    ExitCode::VMSAVE,
    ExitCode::STGI,
    ExitCode::CLGI,
    ExitCode::SKINIT,
]);

/// The wait taken only where a monitor is armed, which the processor never
/// runs the guest's guest with: a guest's guest's `MONITOR` is always
/// intercepted, so the processor's own monitor is never armed for it, and the
/// guest's asking for this exit is answered out of the monitor this hypervisor
/// keeps for its guest — as [`Answer::Wait`](crate::handle::Answer::Wait)
/// says.
pub const ARMED_WAIT: InterceptBitmap = codes([ExitCode::MWAIT_ARMED]);

/// The two required intercepts the processor's own `VMLOAD` and `VMSAVE`
/// virtualization makes unnecessary, by confining both instructions to the
/// guest's guest's memory.
pub const VMSAVE_VIRTUALIZED: InterceptBitmap = codes([ExitCode::VMLOAD, ExitCode::VMSAVE]);

/// The two required intercepts the processor's virtual global interrupt flag
/// makes unnecessary, by giving `STGI` and `CLGI` a flag of the guest's guest's
/// own to act on.
pub const VGIF_VIRTUALIZED: InterceptBitmap = codes([ExitCode::STGI, ExitCode::CLGI]);

/// For every exit code below `0xC0`, whether an exit of the guest's guest goes
/// to the guest outright and whether it needs a closer look.
///
/// Both are bitmaps over exit codes, in the layout of an [`InterceptBitmap`].
/// One cache line, written when the guest's guest is entered and read on every
/// exit it takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C, align(64))]
pub struct Route {
    reflect: [u64; 3],
    decide: [u64; 3],
}

impl Route {
    /// Whether the guest asked to be told of exits reporting `code`.
    ///
    /// The question an exit this hypervisor synthesizes asks, rather than one
    /// the processor took: an exception it raises in the guest's guest, or a
    /// shutdown it caused, goes to the guest exactly where the guest would
    /// have been told of the processor's own.
    #[must_use]
    pub const fn reflects(&self, code: ExitCode) -> bool {
        InterceptBitmap::from_words(self.reflect).intercepts(code)
    }

    /// Every code an exit of which goes to the guest outright.
    #[must_use]
    pub const fn reflected(&self) -> InterceptBitmap {
        InterceptBitmap::from_words(self.reflect)
    }

    /// Every code an exit of which needs a closer look.
    #[must_use]
    pub const fn decided(&self) -> InterceptBitmap {
        InterceptBitmap::from_words(self.decide)
    }
}

/// What an exit of the guest's guest is owed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Routed {
    /// The guest asked for it, and it goes to the guest.
    Reflect,
    /// This hypervisor answers it and resumes the guest's guest.
    Handle(ExitCode),
    /// Who answers it depends on the exit's details.
    Decide(ExitCode),
}

bitflags! {
    /// What decides the composition besides the intercepts the guest asked
    /// for.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct Inputs: u8 {
        /// The guest is told it may control broadcast invalidation, so its
        /// [`TLBSYNC`] intercept is honoured.
        const TLBSYNC = 1 << 0;
        /// The guest's guest runs with virtualized interrupt masking.
        const INTERRUPT_MASKING = 1 << 1;
        /// The processor's `VMLOAD` and `VMSAVE` virtualization is on for the
        /// guest's guest.
        const VMSAVE_VIRTUALIZED = 1 << 2;
        /// The processor's virtual global interrupt flag is on for the
        /// guest's guest.
        const VGIF_VIRTUALIZED = 1 << 3;
        /// The partition protects physical ports, so IOIO interception stays
        /// enabled with the union of both hypervisors' permission maps.
        const IO_PORTS = 1 << 5;
        /// This hypervisor follows the address spaces the guest's guest loads,
        /// so the [`ADDRESS_SPACE_LOADS`] are intercepted.
        const ADDRESS_SPACES = 1 << 6;
        /// L0 hardware-breakpoint kprobes are armed, so [`KPROBE_INTERCEPTS`]
        /// are intercepted and routed through `decide` before L1 sees them.
        const KPROBE = 1 << 7;
    }
}

/// What entering the guest's guest is composed into.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Composed {
    /// How its exits are routed.
    pub route: Route,
    /// The intercepts the processor runs it with.
    pub intercepts: InterceptBitmap,
}

/// Composes the route and the processor's intercepts for a guest's guest whose
/// control block asks for `requested`.
#[must_use]
pub const fn compose(requested: InterceptBitmap, inputs: Inputs) -> Composed {
    let accepted = if inputs.contains(Inputs::TLBSYNC) {
        ACCEPTED.union(TLBSYNC)
    } else {
        ACCEPTED
    };
    let dependent = if inputs.contains(Inputs::INTERRUPT_MASKING) {
        InterceptBitmap::EMPTY
    } else {
        CR8_ACCESS
    };
    let mut required = L0_REQUIRED;
    if inputs.contains(Inputs::VMSAVE_VIRTUALIZED) {
        required = required.difference(VMSAVE_VIRTUALIZED);
    }
    if inputs.contains(Inputs::VGIF_VIRTUALIZED) {
        required = required.difference(VGIF_VIRTUALIZED);
    }
    if inputs.contains(Inputs::IO_PORTS) {
        required = required.with(ExitCode::IOIO);
    }
    if inputs.contains(Inputs::ADDRESS_SPACES) {
        required = required.union(ADDRESS_SPACE_LOADS);
    }
    let decide = CONDITIONAL.union(dependent).union(KPROBE_INTERCEPTS);
    if inputs.contains(Inputs::KPROBE) {
        required = required.union(KPROBE_INTERCEPTS);
    }
    let wanted = requested.intersection(accepted);
    Composed {
        route: Route {
            reflect: wanted.difference(L0_OWNED).words(),
            decide: decide.words(),
        },
        intercepts: wanted
            .difference(STRIPPED)
            .difference(ARMED_WAIT)
            .union(required)
            .union(dependent),
    }
}

/// What an exit reporting `code` is owed, by the route composed at entry.
#[must_use]
#[expect(
    clippy::inline_always,
    reason = "decided before any other work for an exit, in the caller's frame: out of line it \
              costs a call on every exit of a guest's guest"
)]
#[inline(always)]
pub fn route(route: &Route, code: ExitCode) -> Routed {
    match code.index() {
        Some((word, bit)) if route.decide[word] & bit == 0 => {
            if route.reflect[word] & bit != 0 {
                Routed::Reflect
            } else {
                Routed::Handle(code)
            }
        }
        _ => Routed::Decide(code),
    }
}

/// The set of exactly these codes.
const fn codes<const N: usize>(list: [ExitCode; N]) -> InterceptBitmap {
    let mut set = InterceptBitmap::EMPTY;
    let mut index = 0;
    while index < N {
        set = set.with(list[index]);
        index += 1;
    }
    set
}

/// Every code from `first` to `last`, both included.
const fn span(first: ExitCode, last: ExitCode) -> InterceptBitmap {
    let mut set = InterceptBitmap::EMPTY;
    let mut code = first.bits();
    while code <= last.bits() {
        set = set.with(ExitCode::from_bits(code));
        code += 1;
    }
    set
}

/// The exit code of an exception vector, for the constants above.
const fn exception(vector: u8) -> ExitCode {
    match ExitCode::exception(Vector::new(vector)) {
        Some(code) => code,
        None => panic!("only an exception vector has an exit code"),
    }
}

/// The task-priority control register.
const CR8: u8 = 8;

/// The exit of a write of the page-table base register.
const CR3_WRITE: ExitCode = ExitCode::write_control_register(3);

/// The non-maskable-interrupt exception vector, whose intercept has no defined
/// effect.
const NMI_VECTOR: u8 = 2;

/// The coprocessor-segment-overrun vector, reserved since the processors that
/// raised it, whose intercept has no defined effect either.
const OVERRUN_VECTOR: u8 = 9;

const _: () = assert!(
    L0_OWNED.intersection(CONDITIONAL).is_empty(),
    "an exit is either always this hypervisor's or needs a closer look, never both",
);
const _: () = assert!(
    CONDITIONAL.difference(ACCEPTED).is_empty()
        && CR8_ACCESS.difference(ACCEPTED).is_empty()
        && L0_REQUIRED.difference(ACCEPTED).is_empty(),
    "every intercept a decision rests on is one this hypervisor honours",
);
const _: () = assert!(
    STRIPPED.difference(L0_OWNED).is_empty(),
    "an intercept the processor never runs with is one this hypervisor keeps",
);
const _: () = assert!(
    ARMED_WAIT.difference(ACCEPTED).is_empty()
        && ARMED_WAIT
            .intersection(CONDITIONAL.union(L0_OWNED).union(L0_REQUIRED))
            .is_empty(),
    "the armed wait is one the guest may ask for, and that this hypervisor neither keeps nor \
     runs with",
);
const _: () = assert!(
    ADDRESS_SPACE_LOADS
        .difference(ACCEPTED.union(CONDITIONAL))
        .is_empty()
        && ADDRESS_SPACE_LOADS.difference(CONDITIONAL).is_empty()
        && ADDRESS_SPACE_LOADS
            .intersection(L0_REQUIRED.union(L0_OWNED))
            .is_empty(),
    "a load of an address space goes to the guest where it asked for it and is this hypervisor's otherwise",
);
const _: () = assert!(
    VMSAVE_VIRTUALIZED.difference(L0_REQUIRED).is_empty()
        && VGIF_VIRTUALIZED.difference(L0_REQUIRED).is_empty(),
    "only a required intercept can be made unnecessary",
);
const _: () = {
    let handled = L0_REQUIRED.difference(CONDITIONAL.union(L0_OWNED));
    let expected = codes([
        ExitCode::CPUID,
        ExitCode::SHUTDOWN,
        ExitCode::VMRUN,
        ExitCode::MONITOR,
    ]);
    assert!(
        handled.difference(expected).is_empty() && expected.difference(handled).is_empty(),
        "the required intercepts handled without a closer look are CPUID, shutdown, VMRUN and \
         MONITOR",
    );
};
const _: () = assert!(
    size_of::<Route>() == 64 && align_of::<Route>() == 64,
    "the route is one cache line",
);

#[cfg(test)]
mod tests {
    //! The route against every exit code there is, in every combination of the
    //! inputs, and the masks against the values the routing table was derived
    //! with by hand.

    use svm::{ExitCode, intercept::InterceptBitmap};

    use super::{
        ACCEPTED, ADDRESS_SPACE_LOADS, ARMED_WAIT, CONDITIONAL, CR8_ACCESS, Inputs,
        KPROBE_INTERCEPTS, L0_OWNED, L0_REQUIRED, Routed, STRIPPED, TLBSYNC, VGIF_VIRTUALIZED,
        VMSAVE_VIRTUALIZED, compose, route,
    };

    /// Every combination of the inputs.
    fn every_input() -> impl Iterator<Item = Inputs> {
        (0..=Inputs::all().bits()).map(Inputs::from_bits_truncate)
    }

    /// Every code with an intercept bit.
    fn every_code() -> impl Iterator<Item = ExitCode> {
        (0..0xC0).map(ExitCode::from_bits)
    }

    #[test]
    fn the_masks_are_the_derived_values() {
        let table = [
            (L0_OWNED, [0, 0x0000_000F_0000_0000, 0]),
            (CONDITIONAL, [0x8_0000, 0x1D10_0010_0000_0000, 0x87E]),
            (CR8_ACCESS, [0x0100_0100, 0, 0]),
            (
                ACCEPTED,
                [u64::MAX, 0xFFFF_FFFF_FFFF_FDFB, 0x0000_000F_0000_7FFF],
            ),
            (TLBSYNC, [0, 0, 0x0000_0010_0000_0000]),
            (STRIPPED, [0, 0x0000_000C_0000_0000, 0]),
            (L0_REQUIRED, [0, 0x9504_0003_0000_0000, 0xC7F]),
            (VMSAVE_VIRTUALIZED, [0, 0, 0xC]),
            (VGIF_VIRTUALIZED, [0, 0, 0x30]),
            (ARMED_WAIT, [0, 0, 0x1000]),
        ];
        for (mask, words) in table {
            assert_eq!(mask.words(), words);
        }
    }

    #[test]
    fn every_code_below_the_bitmap_is_routed_by_its_class() {
        for inputs in every_input() {
            for requested in [
                InterceptBitmap::EMPTY,
                InterceptBitmap::from_words([u64::MAX; 3]),
            ] {
                let composed = compose(requested, inputs);
                for code in every_code() {
                    let asked = requested.intercepts(code);
                    let accepted = ACCEPTED.intercepts(code)
                        || (inputs.contains(Inputs::TLBSYNC) && TLBSYNC.intercepts(code));
                    let expected = if CONDITIONAL.intercepts(code)
                        || KPROBE_INTERCEPTS.intercepts(code)
                        || (!inputs.contains(Inputs::INTERRUPT_MASKING)
                            && CR8_ACCESS.intercepts(code))
                    {
                        Routed::Decide(code)
                    } else if asked && accepted && !L0_OWNED.intercepts(code) {
                        Routed::Reflect
                    } else {
                        Routed::Handle(code)
                    };
                    assert_eq!(
                        route(&composed.route, code),
                        expected,
                        "{code:?} with {inputs:?}, requested {asked}"
                    );
                }
            }
        }
    }

    #[test]
    fn codes_above_the_bitmap_always_need_a_closer_look() {
        let composed = compose(
            InterceptBitmap::from_words([u64::MAX; 3]),
            Inputs::default(),
        );
        for code in [
            ExitCode::from_bits(0xC0),
            ExitCode::NPF,
            ExitCode::AVIC_INCOMPLETE_IPI,
            ExitCode::AVIC_NOACCEL,
            ExitCode::VMGEXIT,
            ExitCode::from_bits(0x404),
            ExitCode::from_bits(0x406),
            ExitCode::from_bits(0x407),
            ExitCode::from_bits(0xF000_0000),
            ExitCode::INVALID,
            ExitCode::BUSY,
            ExitCode::IDLE_REQUIRED,
            ExitCode::INVALID_PMC,
        ] {
            assert_eq!(route(&composed.route, code), Routed::Decide(code));
        }
    }

    #[test]
    fn the_processor_runs_the_guests_intercepts_plus_what_this_hypervisor_needs() {
        for inputs in every_input() {
            for requested in [
                InterceptBitmap::EMPTY,
                InterceptBitmap::from_words([u64::MAX; 3]),
            ] {
                let intercepts = compose(requested, inputs).intercepts;
                for code in every_code() {
                    let accepted = ACCEPTED.intercepts(code)
                        || (inputs.contains(Inputs::TLBSYNC) && TLBSYNC.intercepts(code));
                    let required = L0_REQUIRED.intercepts(code)
                        && !(inputs.contains(Inputs::VMSAVE_VIRTUALIZED)
                            && VMSAVE_VIRTUALIZED.intercepts(code))
                        && !(inputs.contains(Inputs::VGIF_VIRTUALIZED)
                            && VGIF_VIRTUALIZED.intercepts(code))
                        || (inputs.contains(Inputs::IO_PORTS) && code == ExitCode::IOIO)
                        || (inputs.contains(Inputs::ADDRESS_SPACES)
                            && ADDRESS_SPACE_LOADS.intercepts(code))
                        || (inputs.contains(Inputs::KPROBE) && KPROBE_INTERCEPTS.intercepts(code));
                    let expected = (requested.intercepts(code)
                        && accepted
                        && !STRIPPED.intercepts(code)
                        && !ARMED_WAIT.intercepts(code))
                        || required
                        || (!inputs.contains(Inputs::INTERRUPT_MASKING)
                            && CR8_ACCESS.intercepts(code));
                    assert_eq!(
                        intercepts.intercepts(code),
                        expected,
                        "{code:?} with {inputs:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn a_monitor_is_the_guests_where_it_asked_and_this_hypervisors_otherwise() {
        let code = ExitCode::MONITOR;
        let unasked = compose(InterceptBitmap::EMPTY, Inputs::empty());
        assert!(unasked.intercepts.intercepts(code));
        assert_eq!(route(&unasked.route, code), Routed::Handle(code));
        let asked = compose(InterceptBitmap::EMPTY.with(code), Inputs::empty());
        assert_eq!(route(&asked.route, code), Routed::Reflect);
    }

    #[test]
    fn every_wait_exits_unconditionally_and_is_decided_by_what_the_guest_asked() {
        for asked in [
            InterceptBitmap::EMPTY,
            InterceptBitmap::EMPTY.with(ExitCode::MWAIT),
            InterceptBitmap::EMPTY.with(ExitCode::MWAIT_ARMED),
            InterceptBitmap::EMPTY
                .with(ExitCode::MWAIT)
                .with(ExitCode::MWAIT_ARMED),
        ] {
            let composed = compose(asked, Inputs::empty());
            assert!(composed.intercepts.intercepts(ExitCode::MWAIT));
            assert!(!composed.intercepts.intercepts(ExitCode::MWAIT_ARMED));
            assert_eq!(
                route(&composed.route, ExitCode::MWAIT),
                Routed::Decide(ExitCode::MWAIT)
            );
            for code in [ExitCode::MWAIT, ExitCode::MWAIT_ARMED] {
                assert_eq!(composed.route.reflects(code), asked.intercepts(code));
            }
        }
    }

    #[test]
    fn a_load_of_an_address_space_is_the_guests_where_it_asked_and_this_hypervisors_otherwise() {
        let code = ExitCode::write_control_register(3);
        // Always looked at, so that it is seen on its way to the guest.
        let unwanted = compose(InterceptBitmap::EMPTY, Inputs::empty());
        assert!(!unwanted.intercepts.intercepts(code));
        assert_eq!(route(&unwanted.route, code), Routed::Decide(code));
        let unasked = compose(InterceptBitmap::EMPTY, Inputs::ADDRESS_SPACES);
        assert!(unasked.intercepts.intercepts(code));
        assert!(!unasked.route.reflects(code));
        let asked = compose(InterceptBitmap::EMPTY.with(code), Inputs::ADDRESS_SPACES);
        assert!(asked.route.reflects(code));
        // Reading the register is nobody's business.
        let read = ExitCode::read_control_register(3);
        assert!(!unasked.intercepts.intercepts(read));
    }

    #[test]
    fn port_maps_are_consulted_before_reflection_even_when_l0_requires_ioio() {
        for requested in [
            InterceptBitmap::EMPTY,
            InterceptBitmap::EMPTY.with(ExitCode::IOIO),
        ] {
            let composed = compose(requested, Inputs::IO_PORTS);
            assert!(composed.intercepts.intercepts(ExitCode::IOIO));
            assert_eq!(
                route(&composed.route, ExitCode::IOIO),
                Routed::Decide(ExitCode::IOIO)
            );
            assert_eq!(
                composed.route.reflects(ExitCode::IOIO),
                requested.intercepts(ExitCode::IOIO)
            );
        }
        let unprotected = compose(InterceptBitmap::EMPTY, Inputs::empty());
        assert!(!unprotected.intercepts.intercepts(ExitCode::IOIO));
    }

    #[test]
    fn kprobe_intercepts_route_through_decide_only_while_armed() {
        let debug = super::exception(1);
        let inactive = compose(InterceptBitmap::EMPTY, Inputs::empty());
        assert!(!inactive.intercepts.intercepts(debug));
        assert!(
            !inactive
                .intercepts
                .intercepts(ExitCode::read_debug_register(0))
        );
        assert!(
            !inactive
                .intercepts
                .intercepts(ExitCode::write_debug_register(7))
        );
        // Always in `decide` so toggling kprobes mid-flight takes effect before
        // the next `VMRUN` recomposes the route.
        assert_eq!(route(&inactive.route, debug), Routed::Decide(debug));

        for requested in [
            InterceptBitmap::EMPTY,
            InterceptBitmap::EMPTY
                .with(debug)
                .with(ExitCode::write_debug_register(7)),
        ] {
            let active = compose(requested, Inputs::KPROBE);
            for code in [
                debug,
                ExitCode::read_debug_register(0),
                ExitCode::write_debug_register(7),
            ] {
                assert!(active.intercepts.intercepts(code));
                assert_eq!(route(&active.route, code), Routed::Decide(code));
                assert_eq!(active.route.reflects(code), requested.intercepts(code));
            }
        }
    }

    #[test]
    fn a_requested_intercept_the_guest_needs_reaches_it() {
        // The guest asks for exactly CPUID and a page fault: both go to it, and
        // nothing it did not ask for does.
        let requested = InterceptBitmap::EMPTY
            .with(ExitCode::CPUID)
            .with(ExitCode::from_bits(0x4E));
        let composed = compose(requested, Inputs::INTERRUPT_MASKING);
        assert_eq!(route(&composed.route, ExitCode::CPUID), Routed::Reflect);
        assert_eq!(
            route(&composed.route, ExitCode::from_bits(0x4E)),
            Routed::Reflect
        );
        assert_eq!(
            route(&composed.route, ExitCode::INTR),
            Routed::Handle(ExitCode::INTR)
        );
        assert_eq!(
            route(&composed.route, ExitCode::SHUTDOWN),
            Routed::Handle(ExitCode::SHUTDOWN)
        );
        assert_eq!(
            route(&composed.route, ExitCode::MSR),
            Routed::Decide(ExitCode::MSR)
        );
    }
}
