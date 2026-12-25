//! The control block a guest's guest is run with, built from the one the guest
//! wrote for it.
//!
//! The guest's block says how its guest is to run, but it cannot be run as
//! written: the addresses in it are the guest's, the intercepts are only the
//! ones the guest wants, and the guest's guest has to share the processor with
//! everything this hypervisor needs while it runs. So the block the processor
//! is given is built here, field by field, out of three sources:
//!
//! - the guest's block, each field read once at the guest's `VMRUN`, for the
//!   guest's guest's own state and for what the guest asked of it;
//! - the guest's own block, for what passes through the guest's `VMRUN`
//!   unchanged on a machine of the guest's — its timestamp offset, which its
//!   guest's is added to, its page-attribute table and its speculation
//!   controls;
//! - this hypervisor, for what it never hands over: the intercepts it cannot
//!   run any guest without, the address-space identifier, the nested tables,
//!   and interrupt masking, which stays virtualized so that no guest at any
//!   level can hold off this machine's interrupts.
//!
//! A feature the guest was not told of has its fields left as the block was
//! created, which is zero: the guest asked for something that does not exist
//! on the machine it was shown, and that machine would have ignored it.
//!
//! The registers `VMLOAD` carries are not copied at all. The world switch loads
//! them from the guest's own block whichever block it enters, so they are one
//! set of registers at both levels, as they are on a machine of the guest's.
//!
//! # A group at a time
//!
//! Fields are written in the groups the processor's clean field caches them by,
//! and a group is marked for reading again only where something in it changed:
//! a guest entering the same guest with an unchanged block costs the processor
//! nothing it has cached.
//!
//! The guest's own clean field is honoured the same way for its guest's
//! registers ([`registers`]). Where it says a group is unchanged and the block
//! built from the guest's still holds that group as the guest's block had it at
//! the last entry — or as the processor left it at the last exit, which is
//! what was written back — the group is not read again, and the built block
//! keeps it: what a processor caching the guest's block would do, and all a
//! guest that leaves a bit set over a field it changed is owed. Everything
//! else is read whole at every entry: the control area, whose fields are
//! either cached by no group or are ones this hypervisor composes into
//! something else, and the registers no group caches.

use processor::SvmFeatures;
use svm::{
    CleanBits, ControlArea, InterruptState, SaveArea, Segment, Vmcb, VmcbView,
    control::{InterruptControl, NestedPagingControl, VirtualizationControl},
    intercept::{ErapControl, Intercepts1, TlbControl},
};
use x86_64::{
    PhysAddr,
    registers::{control::Cr0Flags, rflags::RFlags},
};

use crate::{
    events::Virtualized,
    route::{self, Inputs, Route},
    slot::Maps,
};

/// What a guest's guest's block is built from besides the guest's block for
/// it: the guest's own state and this hypervisor's decisions.
#[derive(Clone, Copy, Debug)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each is a separate decision about the guest's guest's block"
)]
pub struct Context {
    /// The guest's own timestamp offset, which its guest's is counted from.
    pub tsc_offset: u64,
    /// The page-attribute table the guest's guest's memory types go through:
    /// the guest's own, which is its guest's too while the guest translates
    /// its guest's memory itself, or the guest's guest's own out of the
    /// guest's block where the guest gives it nested paging.
    pub pat: u64,
    /// The guest's speculation controls, which a `VMRUN` it executed on a
    /// machine of its own would leave in force for its guest.
    pub spec_ctrl: u64,
    /// The tables the guest's guest's physical addresses are translated by:
    /// the guest's memory's own, or the tree composed from the guest's tables
    /// for its guest where the guest gives it nested paging.
    pub nested_cr3: PhysAddr,
    /// The address-space identifier its translations are tagged with.
    pub asid: u32,
    /// The permission maps it runs with.
    pub maps: Maps,
    /// Whether the guest's guest may execute the broadcast invalidations.
    pub invlpgb: bool,
    /// Whether the guest's guest runs with the supervisor shadow-stack check:
    /// on the tree composed for it, the guest having asked for the check, been
    /// told of it, and the check being one its own paging can mark a page for.
    pub shadow_stack: bool,
    /// Whether the guest is told it may control them.
    pub tlbsync: bool,
    /// What of the spin filter the guest is told of: the filter, its cycle
    /// threshold, both or neither.
    pub pause_filter: SvmFeatures,
    /// Whether the return-address predictor is emptied on the way in, so that
    /// nothing the guest left in it steers its guest's returns.
    pub clear_rap: bool,
    /// Whether this hypervisor follows the address spaces the guest's guest
    /// loads.
    pub address_spaces: AddressSpaces,
    /// Whether L0 hardware-breakpoint kprobes are armed for the guest's guest.
    pub kprobe: bool,
    /// What the processor keeps for the guest's guest out of its block.
    pub virtualized: Virtualized,
    /// Whether the processor keeps the block's branch records apart from this
    /// hypervisor's, which every block is run with wherever the machine can:
    /// the guest's guest's recording then covers nothing but its own run.
    pub branch_records: bool,
}

/// Whether this hypervisor follows the address spaces a guest's guest loads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddressSpaces {
    /// It does not: the guest's guest's writes of `CR3` are intercepted only
    /// where the guest asked to be told of them.
    Native,
    /// It does, so the writes are intercepted whatever the guest asked.
    Followed,
}

/// What building a guest's guest's block produced besides the block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Merged {
    /// The groups that changed, which the processor must read again.
    pub soiled: CleanBits,
    /// How the guest's guest's exits are routed.
    pub route: Route,
    /// What the guest asked to be discarded of its guest's translations on
    /// the way in.
    pub flush: TlbControl,
}

/// The groups the guest's guest's registers are cached in: every group of the
/// state-save area but nested paging's, whose page-attribute table is not
/// always the guest's guest's own.
pub const REGISTERS: CleanBits = CleanBits::CONTROL_REGISTERS
    .union(CleanBits::DEBUG_REGISTERS)
    .union(CleanBits::DESCRIPTOR_TABLES)
    .union(CleanBits::SEGMENTS)
    .union(CleanBits::FAULT_ADDRESS)
    .union(CleanBits::CONTROL_FLOW);

/// Loads the guest's guest's registers into `vmcb02`, the state-save area of
/// the block it runs with, out of the guest's block `from`: those of every
/// group in `groups`, and every register no group caches — and its own
/// page-attribute table where the guest gives it `nested_paging`. Answers the
/// groups that changed.
///
/// A group left out keeps what `vmcb02` holds. The privilege level is the
/// block's except where the mode decides it, whichever of the two its source
/// is.
pub fn registers(
    vmcb02: &mut SaveArea,
    from: &VmcbView<'_>,
    groups: CleanBits,
    nested_paging: bool,
) -> CleanBits {
    let mut changed = Changed(CleanBits::empty());
    let group = CleanBits::CONTROL_REGISTERS;
    if groups.contains(group) {
        changed.put(group, &mut vmcb02.cr0, from.cr0());
        changed.put(group, &mut vmcb02.cr3, from.cr3());
        changed.put(group, &mut vmcb02.cr4, from.cr4());
        changed.put(group, &mut vmcb02.efer, from.efer());
    }
    let group = CleanBits::DEBUG_REGISTERS;
    if groups.contains(group) {
        changed.put(group, &mut vmcb02.dr6, from.dr6());
        changed.put(group, &mut vmcb02.dr7, from.dr7());
    }
    let group = CleanBits::DESCRIPTOR_TABLES;
    if groups.contains(group) {
        changed.put(group, &mut vmcb02.gdtr, table(from.gdtr()));
        changed.put(group, &mut vmcb02.idtr, table(from.idtr()));
    }
    let group = CleanBits::SEGMENTS;
    let cpl = if groups.contains(group) {
        changed.put(group, &mut vmcb02.es, from.es());
        changed.put(group, &mut vmcb02.cs, from.cs());
        changed.put(group, &mut vmcb02.ss, from.ss());
        changed.put(group, &mut vmcb02.ds, from.ds());
        from.cpl()
    } else {
        vmcb02.cpl
    };
    let group = CleanBits::FAULT_ADDRESS;
    if groups.contains(group) {
        changed.put(group, &mut vmcb02.cr2, from.cr2());
    }
    let group = CleanBits::CONTROL_FLOW;
    if groups.contains(group) {
        changed.put(group, &mut vmcb02.s_cet, from.s_cet());
        changed.put(group, &mut vmcb02.ssp, from.ssp());
        changed.put(group, &mut vmcb02.isst_addr, from.isst_addr());
    }
    if nested_paging {
        changed.put(CleanBits::NESTED_PAGING, &mut vmcb02.g_pat, from.g_pat());
    }
    vmcb02.rip = from.rip();
    vmcb02.rsp = from.rsp();
    vmcb02.rax = from.rax();
    vmcb02.rflags = from.rflags();
    let cpl = privilege(vmcb02.cr0, vmcb02.rflags, cpl);
    changed.put(CleanBits::SEGMENTS, &mut vmcb02.cpl, cpl);
    changed.0
}

/// Builds the rest of `vmcb02`, the block a guest's guest runs with, out of the
/// guest's block for it — `control`, as it was read — and `context`, once its
/// registers are in place.
///
/// `vmcb02` holds whatever it was last built from, so only what differs from
/// that is reported soiled.
pub fn merge(vmcb02: &mut Vmcb, control: &ControlArea, context: &Context) -> Merged {
    let mut changed = Changed(CleanBits::empty());
    let route = intercepts(&mut vmcb02.control, control, context, &mut changed);
    changed.put(CleanBits::ASID, &mut vmcb02.control.asid, context.asid);
    let group = CleanBits::PERMISSION_MAPS;
    let maps = context.maps;
    changed.put(
        group,
        &mut vmcb02.control.msr_permissions,
        maps.msr.as_u64(),
    );
    changed.put(group, &mut vmcb02.control.io_permissions, maps.io);
    if maps.l0_io {
        // The composite's storage is reused but its contents were rebuilt for
        // this entry, including changes on every page of the guest's map.
        changed.0 |= group;
    }
    interrupts(
        &mut vmcb02.control,
        control,
        context.virtualized,
        &mut changed,
    );
    nested_paging(vmcb02, control, context, &mut changed);
    uncached(vmcb02, control, context);
    Merged {
        soiled: changed.0,
        route,
        flush: control.tlb_control,
    }
}

/// The intercepts the guest's guest runs with and how its exits are routed,
/// both composed from what the guest asked for, and the timestamp offset and
/// the spin filter, which share their group.
///
/// The filter is the guest's own, run by the processor on its guest's block as
/// it would run it on the guest's: its count and threshold where the guest
/// intercepts `PAUSE` and was told of each, and neither otherwise — without
/// the intercept the processor reads neither, and without the feature the
/// guest's machine would have ignored the field.
fn intercepts(
    vmcb02: &mut ControlArea,
    control: &ControlArea,
    context: &Context,
    changed: &mut Changed,
) -> Route {
    let mut inputs = Inputs::empty();
    inputs.set(Inputs::TLBSYNC, context.tlbsync);
    inputs.set(
        Inputs::INTERRUPT_MASKING,
        control.interrupt_control.intercept_interrupt_masking(),
    );
    inputs.set(
        Inputs::VGIF_VIRTUALIZED,
        context.virtualized.contains(Virtualized::GIF),
    );

    inputs.set(
        Inputs::ADDRESS_SPACES,
        context.address_spaces == AddressSpaces::Followed,
    );
    inputs.set(Inputs::KPROBE, context.kprobe);
    inputs.set(Inputs::IO_PORTS, context.maps.l0_io);
    let composed = route::compose(control.intercept_bitmap(), inputs);
    if vmcb02.intercept_bitmap() != composed.intercepts {
        vmcb02.set_intercept_bitmap(composed.intercepts);
        changed.0 |= CleanBits::INTERCEPTS;
    }
    changed.put(
        CleanBits::INTERCEPTS,
        &mut vmcb02.tsc_offset,
        context.tsc_offset.wrapping_add(control.tsc_offset),
    );
    let pausing = control.intercept_1.contains(Intercepts1::PAUSE);
    let filter = |feature, value| {
        if pausing && context.pause_filter.contains(feature) {
            value
        } else {
            0
        }
    };
    changed.put(
        CleanBits::INTERCEPTS,
        &mut vmcb02.pause_filter_count,
        filter(SvmFeatures::PAUSE_FILTER, control.pause_filter_count),
    );
    changed.put(
        CleanBits::INTERCEPTS,
        &mut vmcb02.pause_filter_threshold,
        filter(
            SvmFeatures::PAUSE_FILTER_THRESHOLD,
            control.pause_filter_threshold,
        ),
    );
    composed.route
}

/// The guest's guest's virtual interrupt state: the guest's request for an
/// interrupt in it and its task priority, with interrupt masking virtualized
/// whatever the guest asked — and its global interrupt flag and
/// non-maskable-interrupt masking, with the non-maskable interrupt the guest
/// posts for it, where `virtualized` says the processor keeps them.
///
/// Nothing else of the word is carried. The guest is not told of
/// hardware-driven interrupt delivery.
fn interrupts(
    vmcb02: &mut ControlArea,
    control: &ControlArea,
    virtualized: Virtualized,
    changed: &mut Changed,
) {
    let from = control.interrupt_control;
    let mut interrupts = InterruptControl::new()
        .with_virtual_tpr(from.virtual_tpr())
        .with_virtual_irq_pending(from.virtual_irq_pending())
        .with_virtual_priority(from.virtual_priority())
        .with_ignore_virtual_tpr(from.ignore_virtual_tpr())
        .with_virtual_vector(from.virtual_vector())
        .with_intercept_interrupt_masking(true);
    if virtualized.contains(Virtualized::GIF) {
        interrupts = interrupts
            .with_virtual_gif_enable(true)
            .with_virtual_gif(from.virtual_gif());
    }
    if virtualized.contains(Virtualized::NMI) {
        interrupts = interrupts
            .with_virtual_nmi_enable(true)
            .with_virtual_nmi_pending(from.virtual_nmi_pending())
            .with_virtual_nmi_masked(from.virtual_nmi_masked());
    }
    changed.put(
        CleanBits::INTERRUPT,
        &mut vmcb02.interrupt_control,
        interrupts,
    );
}

/// The tables the guest's guest's physical addresses are translated by, and
/// the page-attribute table its memory types go through, as the context says.
///
/// Without nested paging of the guest's, the guest's guest translates its own
/// linear addresses with tables the guest maintains for it, into what the
/// guest calls physical — so it runs on the guest's own memory's tables, and
/// its memory types are the guest's. With it, the guest's guest's physical
/// addresses are the guest's tables' to translate, so it runs on the tables
/// composed from them, and its memory types are its own table's combined with
/// what the guest's tables select — and the guest-mode execute trap is the
/// guest's to ask for, its block `control` carrying it only where it was told
/// of the trap: the composed tree's leaves carry what the guest's tables say
/// of supervisor execution. Without, the trap stays off, which on the guest's
/// memory's tables would deny the guest's guest's supervisor code every page.
/// The supervisor shadow-stack check is the same: the composed tree's leaves
/// carry what the guest's tables mark for a shadow stack, so the check is
/// carried as the context says and never as the block asked, which on the
/// guest's memory's tables would restrict a page of the guest's own.
fn nested_paging(
    vmcb02: &mut Vmcb,
    control: &ControlArea,
    context: &Context,
    changed: &mut Changed,
) {
    let asked = control.nested_paging;
    let paging = NestedPagingControl::new()
        .with_enabled(true)
        .with_guest_mode_execute_trap(asked.enabled() && asked.guest_mode_execute_trap())
        .with_supervisor_shadow_stack_check(context.shadow_stack)
        .with_invlpgb_enable(context.invlpgb);
    let group = CleanBits::NESTED_PAGING;
    changed.put(group, &mut vmcb02.control.nested_paging, paging);
    changed.put(
        group,
        &mut vmcb02.control.nested_cr3,
        context.nested_cr3.as_u64(),
    );
    changed.put(group, &mut vmcb02.save.g_pat, context.pat);
}

/// The fields of the control area the processor caches under no group, which
/// it reads afresh at every entry, and the speculation controls.
///
/// The event the guest is injecting into its guest goes with the address after
/// the instruction that raised it, where that is how it is delivered. Of the
/// word of what the processor keeps for the guest's guest, only its branch
/// records are this hypervisor's to turn on — the rest is the guest's to ask
/// for, and carried nowhere.
fn uncached(vmcb02: &mut Vmcb, control: &ControlArea, context: &Context) {
    let into = &mut vmcb02.control;
    into.interrupt_state =
        InterruptState::new().with_interrupt_shadow(control.interrupt_state.interrupt_shadow());
    into.event_injection = control.event_injection;
    if inject::raised_by_instruction(control.event_injection) {
        into.next_rip = control.next_rip;
    }
    into.erap_control = if context.clear_rap {
        ErapControl::CLEAR_RAP
    } else {
        ErapControl::empty()
    };
    into.virtualization_control =
        VirtualizationControl::new().with_last_branch_record(context.branch_records);
    vmcb02.save.spec_ctrl = context.spec_ctrl;
}

/// A descriptor table's register: its base and limit, the only parts of it
/// there are.
const fn table(from: Segment) -> Segment {
    Segment {
        limit: from.limit,
        base: from.base,
        ..Segment::null()
    }
}

/// The privilege level a guest's guest with `cr0` and `rflags` runs at, which
/// is `cpl` except where the mode decides it: zero in real mode, three in
/// virtual-8086 mode.
///
/// What the processor would force anyway, applied here so that an exit made
/// before the guest's guest ever ran reports what the processor would have.
fn privilege(cr0: u64, rflags: u64, cpl: u8) -> u8 {
    if !Cr0Flags::from_bits_retain(cr0).contains(Cr0Flags::PROTECTED_MODE_ENABLE) {
        REAL_MODE_PRIVILEGE
    } else if RFlags::from_bits_retain(rflags).contains(RFlags::VIRTUAL_8086_MODE) {
        VIRTUAL_8086_PRIVILEGE
    } else {
        cpl & PRIVILEGE_BITS
    }
}

/// What the groups a build has changed are, collected as it goes.
struct Changed(CleanBits);

impl Changed {
    /// Stores `value` in `field`, and records `group` as changed if that
    /// changed it.
    fn put<T: PartialEq>(&mut self, group: CleanBits, field: &mut T, value: T) {
        if *field != value {
            *field = value;
            self.0 |= group;
        }
    }
}

/// The privilege level a processor in real mode runs at.
const REAL_MODE_PRIVILEGE: u8 = 0;

/// The privilege level a processor in virtual-8086 mode runs at.
const VIRTUAL_8086_PRIVILEGE: u8 = 3;

/// The bits of a privilege level.
const PRIVILEGE_BITS: u8 = 0b11;

#[cfg(test)]
mod tests {
    //! The block built from a guest's block, against what each source decides.

    use core::ptr::NonNull;

    use descriptors::Vector;
    use processor::SvmFeatures;
    use svm::{
        CleanBits, ControlArea, Event, ExitCode, InterruptState, SaveArea, Vmcb, VmcbView,
        control::{
            CONTROL_AREA_BYTES, InterruptControl, NestedPagingControl, VirtualizationControl,
        },
        intercept::{ErapControl, Intercepts1, Intercepts2, Intercepts2Flags, TlbControl},
    };
    use x86_64::{
        PhysAddr,
        registers::{control::Cr0Flags, rflags::RFlags},
    };

    use super::{AddressSpaces, Context, Merged, REGISTERS, merge, registers};
    use crate::{
        events::Virtualized,
        route::{ACCEPTED, L0_REQUIRED},
        slot::Maps,
    };

    /// A guest whose own state is distinct in every field the build takes.
    const CONTEXT: Context = Context {
        tsc_offset: u64::MAX,
        pat: 0x0007_0406_0007_0406,
        spec_ctrl: 0b101,
        nested_cr3: PhysAddr::new(0x1234_5000),
        asid: 9,
        maps: Maps {
            msr: PhysAddr::new(0x5000),
            io: 0x8000,
            l0_io: false,
        },
        invlpgb: true,
        shadow_stack: false,
        tlbsync: false,
        pause_filter: SvmFeatures::PAUSE_FILTER.union(SvmFeatures::PAUSE_FILTER_THRESHOLD),
        clear_rap: true,
        address_spaces: AddressSpaces::Native,
        kprobe: false,
        virtualized: Virtualized::empty(),
        branch_records: false,
    };

    #[test]
    fn l0_ports_survive_a_clear_l1_intercept_and_refresh_the_composite() {
        let mut from = Vmcb::zeroed();
        let mut vmcb02 = Vmcb::zeroed();
        let context = Context {
            maps: Maps {
                l0_io: true,
                ..CONTEXT.maps
            },
            ..CONTEXT
        };
        let first = merge(&mut vmcb02, &from.control, &context);
        assert!(vmcb02.control.intercept_1.contains(Intercepts1::IOIO_PROT));
        assert!(first.soiled.contains(CleanBits::INTERCEPTS));
        assert!(first.soiled.contains(CleanBits::PERMISSION_MAPS));
        assert!(!first.route.reflects(ExitCode::IOIO));
        let rebuilt = merge(&mut vmcb02, &from.control, &context);
        assert!(rebuilt.soiled.contains(CleanBits::PERMISSION_MAPS));
        from.control.intercept_1 |= Intercepts1::IOIO_PROT;
        let requested = merge(&mut vmcb02, &from.control, &context);
        assert!(requested.route.reflects(ExitCode::IOIO));
    }

    /// The guest's block `from`, read a field at a time.
    fn view(from: &mut Vmcb) -> VmcbView<'_> {
        // SAFETY: a block of the test's own, aligned as every block is and
        // alive for as long as the view borrows it.
        unsafe { VmcbView::new(NonNull::from(from)) }
    }

    /// Builds `vmcb02` out of the guest's block `from` and `context` as an
    /// entry reading every group of the guest's block does, answering what
    /// that produced besides the block, with every group either half changed.
    fn build(vmcb02: &mut Vmcb, from: &mut Vmcb, context: &Context) -> Merged {
        let nested_paging = from.control.nested_paging.enabled();
        let loaded = registers(&mut vmcb02.save, &view(from), REGISTERS, nested_paging);
        let merged = merge(vmcb02, &from.control, context);
        Merged {
            soiled: merged.soiled | loaded,
            ..merged
        }
    }

    /// A guest's block for a guest in protected mode at privilege three.
    fn guest() -> Vmcb {
        let mut vmcb = Vmcb::zeroed();
        vmcb.control.intercept_1 = Intercepts1::SMI | Intercepts1::INIT | Intercepts1::RDTSC;
        vmcb.control.intercept_2 = Intercepts2::from_flags(Intercepts2Flags::VMRUN);
        vmcb.control.tsc_offset = 2;
        vmcb.control.interrupt_control = vmcb
            .control
            .interrupt_control
            .with_virtual_tpr(5)
            .with_virtual_irq_pending(true)
            .with_virtual_vector(0x40)
            .with_intercept_interrupt_masking(true)
            .with_avic_enable(true)
            .with_virtual_gif_enable(true);
        vmcb.save.cr0 = Cr0Flags::PROTECTED_MODE_ENABLE.bits();
        vmcb.save.cpl = 3;
        vmcb.save.rip = 0x1000;
        vmcb
    }

    #[test]
    fn monitors_and_waits_always_exit_and_never_conditionally() {
        let mut from = guest();
        let mut vmcb02 = Vmcb::zeroed();
        let merged = build(&mut vmcb02, &mut from, &CONTEXT);
        for code in [ExitCode::MONITOR, ExitCode::MWAIT] {
            assert!(vmcb02.control.intercept_bitmap().intercepts(code));
            assert!(!merged.route.reflects(code), "the guest did not ask for it");
        }
        assert!(
            !vmcb02
                .control
                .intercept_bitmap()
                .intercepts(ExitCode::MWAIT_ARMED)
        );
    }

    #[test]
    fn writes_of_cr3_are_intercepted_while_this_hypervisor_follows_the_address_spaces() {
        let mut from = guest();
        let mut vmcb02 = Vmcb::zeroed();
        let code = ExitCode::write_control_register(3);
        let followed = Context {
            address_spaces: AddressSpaces::Followed,
            ..CONTEXT
        };
        let merged = build(&mut vmcb02, &mut from, &followed);
        assert!(vmcb02.control.intercept_bitmap().intercepts(code));
        assert!(!merged.route.reflects(code), "the guest did not ask for it");
        let merged = merge(&mut vmcb02, &from.control, &CONTEXT);
        assert!(merged.soiled.contains(CleanBits::INTERCEPTS));
        assert!(!vmcb02.control.intercept_bitmap().intercepts(code));
    }

    #[test]
    fn the_guests_own_state_and_this_hypervisors_decisions_go_where_they_belong() {
        let mut from = guest();
        let mut vmcb02 = Vmcb::zeroed();
        let merged = build(&mut vmcb02, &mut from, &CONTEXT);

        let intercepts = vmcb02.control.intercept_bitmap();
        assert!(L0_REQUIRED.difference(intercepts).is_empty());
        assert!(intercepts.intercepts(ExitCode::RDTSC));
        assert!(!intercepts.intercepts(ExitCode::SMI) && !intercepts.intercepts(ExitCode::INIT));
        assert_eq!(
            vmcb02.control.tsc_offset, 1,
            "the two offsets add, wrapping"
        );
        assert_eq!(vmcb02.control.asid, 9);
        assert_eq!(
            (
                vmcb02.control.msr_permissions,
                vmcb02.control.io_permissions
            ),
            (0x5000, 0x8000)
        );
        let interrupts = vmcb02.control.interrupt_control;
        assert!(interrupts.intercept_interrupt_masking());
        assert!(interrupts.virtual_irq_pending());
        assert_eq!(
            (interrupts.virtual_tpr(), interrupts.virtual_vector()),
            (5, 0x40)
        );
        assert!(!interrupts.avic_enable() && !interrupts.virtual_gif_enable());
        assert!(vmcb02.control.nested_paging.enabled());
        assert!(vmcb02.control.nested_paging.invlpgb_enable());
        assert_eq!(vmcb02.control.nested_cr3, 0x1234_5000);
        assert_eq!(vmcb02.save.g_pat, CONTEXT.pat);
        assert_eq!(vmcb02.save.spec_ctrl, CONTEXT.spec_ctrl);
        assert_eq!(vmcb02.save.cpl, 3);
        assert_eq!(vmcb02.save.rip, 0x1000);
        assert_eq!(vmcb02.control.erap_control, ErapControl::CLEAR_RAP);
        assert_eq!(merged.flush, TlbControl::DoNothing);
        assert!(merged.soiled.contains(
            CleanBits::INTERCEPTS
                | CleanBits::ASID
                | CleanBits::INTERRUPT
                | CleanBits::NESTED_PAGING
                | CleanBits::CONTROL_REGISTERS
                | CleanBits::SEGMENTS
        ));
    }

    #[test]
    fn what_the_processor_keeps_for_the_guests_guest_is_carried() {
        let mut from = guest();
        from.control.interrupt_control = from
            .control
            .interrupt_control
            .with_virtual_gif(true)
            .with_virtual_nmi_enable(true)
            .with_virtual_nmi_pending(true)
            .with_virtual_nmi_masked(true);
        from.control.intercept_2 = Intercepts2::from_flags(Intercepts2Flags::VMRUN);
        let mut vmcb02 = Vmcb::zeroed();
        let context = Context {
            virtualized: Virtualized::GIF | Virtualized::NMI,
            ..CONTEXT
        };
        build(&mut vmcb02, &mut from, &context);
        let interrupts = vmcb02.control.interrupt_control;
        assert!(interrupts.virtual_gif_enable() && interrupts.virtual_gif());
        assert!(interrupts.virtual_nmi_enable());
        assert!(interrupts.virtual_nmi_pending() && interrupts.virtual_nmi_masked());
        let intercepts = vmcb02.control.intercept_bitmap();
        assert!(
            !intercepts.intercepts(ExitCode::STGI) && !intercepts.intercepts(ExitCode::CLGI),
            "the processor runs them against the block's own flag"
        );

        build(&mut vmcb02, &mut from, &CONTEXT);
        let interrupts = vmcb02.control.interrupt_control;
        assert!(!interrupts.virtual_gif_enable() && !interrupts.virtual_nmi_enable());
        assert!(!interrupts.virtual_nmi_pending());
        assert!(vmcb02.control.intercept_bitmap().intercepts(ExitCode::STGI));
    }

    #[test]
    fn the_execute_trap_is_carried_only_with_the_guests_nested_paging() {
        let mut from = guest();
        let mut vmcb02 = Vmcb::zeroed();
        from.control.nested_paging = NestedPagingControl::new().with_guest_mode_execute_trap(true);
        build(&mut vmcb02, &mut from, &CONTEXT);
        assert!(
            !vmcb02.control.nested_paging.guest_mode_execute_trap(),
            "not on the guest's memory's own tables"
        );
        from.control.nested_paging = from.control.nested_paging.with_enabled(true);
        let merged = build(&mut vmcb02, &mut from, &CONTEXT);
        assert!(vmcb02.control.nested_paging.guest_mode_execute_trap());
        assert!(
            merged.soiled.contains(CleanBits::NESTED_PAGING),
            "and turning it on is read again"
        );
    }

    #[test]
    fn the_shadow_stack_check_is_carried_only_as_the_context_says() {
        let mut from = guest();
        let mut vmcb02 = Vmcb::zeroed();
        from.control.nested_paging = NestedPagingControl::new()
            .with_enabled(true)
            .with_supervisor_shadow_stack_check(true);
        build(&mut vmcb02, &mut from, &CONTEXT);
        assert!(
            !vmcb02.control.nested_paging.supervisor_shadow_stack_check(),
            "not for a guest that was not told, or whose tables cannot mark a page"
        );
        let checked = Context {
            shadow_stack: true,
            ..CONTEXT
        };
        let merged = build(&mut vmcb02, &mut from, &checked);
        assert!(vmcb02.control.nested_paging.supervisor_shadow_stack_check());
        assert!(
            merged.soiled.contains(CleanBits::NESTED_PAGING),
            "and turning it on is read again"
        );
        from.control.nested_paging = NestedPagingControl::new();
        build(&mut vmcb02, &mut from, &checked);
        assert!(
            vmcb02.control.nested_paging.supervisor_shadow_stack_check(),
            "the context decides, which only says so with nested paging of the guest's"
        );
    }

    #[test]
    fn only_what_changed_is_read_again() {
        let mut from = guest();
        let mut vmcb02 = Vmcb::zeroed();
        build(&mut vmcb02, &mut from, &CONTEXT);
        let again = build(&mut vmcb02, &mut from, &CONTEXT);
        assert_eq!(again.soiled, CleanBits::empty());

        from.save.cr4 = 1 << 5;
        from.save.rip = 0x2000;
        let changed = build(&mut vmcb02, &mut from, &CONTEXT);
        assert_eq!(changed.soiled, CleanBits::CONTROL_REGISTERS);
        assert_eq!(vmcb02.save.rip, 0x2000);
    }

    #[test]
    fn a_group_left_out_keeps_what_the_built_block_holds() {
        let mut from = guest();
        let mut vmcb02 = Vmcb::zeroed();
        build(&mut vmcb02, &mut from, &CONTEXT);
        from.save.cr4 = 1 << 5;
        from.save.es.base = 0x8000;
        from.save.rip = 0x2000;
        let changed = registers(
            &mut vmcb02.save,
            &view(&mut from),
            REGISTERS.difference(CleanBits::CONTROL_REGISTERS),
            false,
        );
        assert_eq!(changed, CleanBits::SEGMENTS);
        assert_eq!(vmcb02.save.cr4, 0, "what the block was built with");
        assert_eq!(vmcb02.save.es.base, 0x8000);
        assert_eq!(
            vmcb02.save.rip, 0x2000,
            "cached by no group, so always read"
        );
    }

    #[test]
    fn the_mode_forces_the_privilege_level_whichever_its_source() {
        let mut from = guest();
        let mut vmcb02 = Vmcb::zeroed();
        build(&mut vmcb02, &mut from, &CONTEXT);
        from.save.rflags = RFlags::VIRTUAL_8086_MODE.bits();
        from.save.cpl = 0;
        let changed = registers(
            &mut vmcb02.save,
            &view(&mut from),
            REGISTERS.difference(CleanBits::SEGMENTS),
            false,
        );
        assert_eq!(
            vmcb02.save.cpl, 3,
            "virtual-8086 mode, from the built block"
        );
        assert_eq!(changed, CleanBits::empty(), "which was at three already");
    }

    #[test]
    fn the_guests_guests_own_attribute_table_is_read_where_it_has_one() {
        let mut from = guest();
        from.save.g_pat = 0x0606_0606_0606_0606;
        let mut vmcb02 = Vmcb::zeroed();
        let changed = registers(&mut vmcb02.save, &view(&mut from), REGISTERS, true);
        assert_eq!(vmcb02.save.g_pat, from.save.g_pat);
        assert!(changed.contains(CleanBits::NESTED_PAGING));
        let mut vmcb02 = Vmcb::zeroed();
        registers(&mut vmcb02.save, &view(&mut from), REGISTERS, false);
        assert_eq!(
            vmcb02.save.g_pat, 0,
            "the guest's own, put there by the rest"
        );
    }

    #[test]
    fn the_privilege_level_is_what_the_mode_forces() {
        let mut from = guest();
        let mut vmcb02 = Vmcb::zeroed();
        from.save.cr0 = 0;
        build(&mut vmcb02, &mut from, &CONTEXT);
        assert_eq!(vmcb02.save.cpl, 0, "real mode");
        from.save.cr0 = Cr0Flags::PROTECTED_MODE_ENABLE.bits();
        from.save.cpl = 0;
        from.save.rflags = RFlags::VIRTUAL_8086_MODE.bits();
        build(&mut vmcb02, &mut from, &CONTEXT);
        assert_eq!(vmcb02.save.cpl, 3, "virtual-8086 mode");
    }

    #[test]
    fn an_injected_software_interrupt_takes_its_return_address_along() {
        let mut from = guest();
        let mut vmcb02 = Vmcb::zeroed();
        from.control.next_rip = 0x1002;
        from.control.event_injection = Event::exception(Vector::GENERAL_PROTECTION);
        build(&mut vmcb02, &mut from, &CONTEXT);
        assert_eq!(vmcb02.control.event_injection, from.control.event_injection);
        assert_eq!(vmcb02.control.next_rip, 0, "a fault has no return address");
        from.control.event_injection = Event::software(Vector::new(0x80));
        build(&mut vmcb02, &mut from, &CONTEXT);
        assert_eq!(vmcb02.control.next_rip, 0x1002);
    }

    #[test]
    fn the_spin_filter_is_carried_where_it_is_asked_for_and_was_told_of() {
        let mut from = guest();
        from.control.pause_filter_count = 100;
        from.control.pause_filter_threshold = 40;
        let mut vmcb02 = Vmcb::zeroed();
        build(&mut vmcb02, &mut from, &CONTEXT);
        assert_eq!(
            (
                vmcb02.control.pause_filter_count,
                vmcb02.control.pause_filter_threshold
            ),
            (0, 0),
            "nothing is filtered where PAUSE is not intercepted"
        );

        from.control.intercept_1 |= Intercepts1::PAUSE;
        let merged = build(&mut vmcb02, &mut from, &CONTEXT);
        assert!(vmcb02.control.intercept_1.contains(Intercepts1::PAUSE));
        assert_eq!(
            (
                vmcb02.control.pause_filter_count,
                vmcb02.control.pause_filter_threshold
            ),
            (100, 40)
        );
        assert!(merged.soiled.contains(CleanBits::INTERCEPTS));

        let context = Context {
            pause_filter: SvmFeatures::PAUSE_FILTER,
            ..CONTEXT
        };
        build(&mut vmcb02, &mut from, &context);
        assert_eq!(
            (
                vmcb02.control.pause_filter_count,
                vmcb02.control.pause_filter_threshold
            ),
            (100, 0),
            "a threshold the guest was not told of is ignored"
        );
        let context = Context {
            pause_filter: SvmFeatures::empty(),
            ..CONTEXT
        };
        build(&mut vmcb02, &mut from, &context);
        assert_eq!(
            (
                vmcb02.control.pause_filter_count,
                vmcb02.control.pause_filter_threshold
            ),
            (0, 0),
            "and so is a filter"
        );
    }

    #[test]
    fn the_predictor_is_left_alone_where_it_cannot_be_emptied() {
        let mut from = guest();
        let mut vmcb02 = Vmcb::zeroed();
        let context = Context {
            clear_rap: false,
            ..CONTEXT
        };
        build(&mut vmcb02, &mut from, &context);
        assert_eq!(vmcb02.control.erap_control, ErapControl::empty());
    }

    #[test]
    fn of_a_block_with_every_bit_set_only_what_is_carried_arrives() {
        // Every field of the guest's block set, as a guest asking for every
        // feature there is would set it: what the built block holds is what
        // this hypervisor carries for what the guest was told of, and every
        // other bit is as the block was created.
        let mut from = Vmcb::zeroed();
        from.control = ControlArea::from_bytes(&[u8::MAX; CONTROL_AREA_BYTES]);
        from.save.as_bytes_mut().fill(u8::MAX);
        let (control, save) = (from.control, from.save);
        let told_nothing = Context {
            pause_filter: SvmFeatures::empty(),
            virtualized: Virtualized::empty(),
            ..CONTEXT
        };
        let told_everything = Context {
            virtualized: Virtualized::GIF | Virtualized::NMI,
            ..CONTEXT
        };
        for (context, told) in [(told_nothing, false), (told_everything, true)] {
            let mut vmcb02 = Vmcb::zeroed();
            build(&mut vmcb02, &mut from, &context);
            only_carried_controls(&vmcb02.control, &control, told);
            assert!(
                vmcb02.save.as_bytes() == carried_registers(&save).as_bytes(),
                "the save area holds exactly the carried registers"
            );
        }
    }

    /// Checks that `built`, built from `control` with every bit set, holds
    /// only what is carried for a guest told of every feature that is carried,
    /// where `told` says so, or of none.
    fn only_carried_controls(built: &ControlArea, control: &ControlArea, told: bool) {
        assert!(
            built
                .intercept_bitmap()
                .difference(ACCEPTED.union(L0_REQUIRED))
                .is_empty(),
            "no intercept of a feature the guest was not told of"
        );
        let filter = if told { u16::MAX } else { 0 };
        assert_eq!(
            (built.pause_filter_count, built.pause_filter_threshold),
            (filter, filter)
        );
        assert_eq!(built.tsc_offset, CONTEXT.tsc_offset.wrapping_add(u64::MAX));
        assert_eq!(built.asid, CONTEXT.asid);
        assert_eq!(
            (built.msr_permissions, built.io_permissions),
            (CONTEXT.maps.msr.as_u64(), CONTEXT.maps.io)
        );
        assert_eq!(built.tlb_control, TlbControl::DoNothing);
        assert_eq!(built.erap_control, ErapControl::CLEAR_RAP);

        let mut interrupts = InterruptControl::new()
            .with_virtual_tpr(0xF)
            .with_virtual_irq_pending(true)
            .with_virtual_priority(0xF)
            .with_ignore_virtual_tpr(true)
            .with_virtual_vector(u8::MAX)
            .with_intercept_interrupt_masking(true);
        if told {
            interrupts = interrupts
                .with_virtual_gif_enable(true)
                .with_virtual_gif(true)
                .with_virtual_nmi_enable(true)
                .with_virtual_nmi_pending(true)
                .with_virtual_nmi_masked(true);
        }
        assert_eq!(built.interrupt_control, interrupts);
        assert_eq!(
            built.interrupt_state,
            InterruptState::new().with_interrupt_shadow(true)
        );
        assert_eq!(
            built.nested_paging,
            NestedPagingControl::new()
                .with_enabled(true)
                .with_guest_mode_execute_trap(true)
                .with_invlpgb_enable(CONTEXT.invlpgb),
            "no encryption, shadow-stack check or read-only tables; the execute trap the              block asks for, which masking leaves only where the guest was told of it"
        );
        assert_eq!(built.nested_cr3, CONTEXT.nested_cr3.as_u64());
        assert_eq!(built.event_injection, control.event_injection);
        assert_eq!(
            built.virtualization_control,
            VirtualizationControl::new(),
            "no branch records, VMSAVE virtualization, sampling or counters"
        );
        for (field, value) in [
            ("APIC bar", built.avic_apic_bar),
            ("GHCB", built.ghcb_gpa),
            ("backing page", built.avic_backing_page),
            ("logical table", built.avic_logical_table),
            ("physical table", built.avic_physical_table.into_bits()),
            ("VMSA", built.vmsa_pointer),
            ("VMGEXIT RAX", built.vmgexit_rax),
            ("allowed SEV features", built.allowed_sev_features),
            ("guest SEV features", built.guest_sev_features),
            ("bus-lock threshold", u64::from(built.bus_lock_threshold)),
            ("VMGEXIT CPL", u64::from(built.vmgexit_cpl)),
            ("IRR update", u64::from(built.update_irr)),
        ] {
            assert_eq!(value, 0, "{field}");
        }
        assert_eq!(built.requested_irr, [0; 8]);
    }

    /// The save area a block with every bit of `save` set is built with: the
    /// guest's guest's own registers, the guest's page-attribute table and
    /// speculation controls, and nothing else — no register `VMLOAD` carries,
    /// no branch record, no state of a feature the guest's guest was never
    /// given.
    fn carried_registers(save: &SaveArea) -> SaveArea {
        let mut expected = SaveArea::zeroed();
        for (to, from) in [
            (&mut expected.cr0, save.cr0),
            (&mut expected.cr2, save.cr2),
            (&mut expected.cr3, save.cr3),
            (&mut expected.cr4, save.cr4),
            (&mut expected.efer, save.efer),
            (&mut expected.dr6, save.dr6),
            (&mut expected.dr7, save.dr7),
            (&mut expected.s_cet, save.s_cet),
            (&mut expected.ssp, save.ssp),
            (&mut expected.isst_addr, save.isst_addr),
            (&mut expected.rip, save.rip),
            (&mut expected.rsp, save.rsp),
            (&mut expected.rax, save.rax),
            (&mut expected.rflags, save.rflags),
            (&mut expected.g_pat, CONTEXT.pat),
            (&mut expected.spec_ctrl, CONTEXT.spec_ctrl),
        ] {
            *to = from;
        }
        expected.es = save.es;
        expected.cs = save.cs;
        expected.ss = save.ss;
        expected.ds = save.ds;
        for (to, from) in [
            (&mut expected.gdtr, save.gdtr),
            (&mut expected.idtr, save.idtr),
        ] {
            to.limit = from.limit;
            to.base = from.base;
        }
        // Virtual-8086 mode, which every flag set includes, forces privilege
        // three.
        expected.cpl = 3;
        expected
    }

    #[test]
    fn the_processor_keeps_the_records_apart_where_this_hypervisor_asks() {
        let from = Vmcb::zeroed();
        let mut vmcb02 = Vmcb::zeroed();
        let context = Context {
            branch_records: true,
            ..CONTEXT
        };
        merge(&mut vmcb02, &from.control, &context);
        assert_eq!(
            vmcb02.control.virtualization_control,
            VirtualizationControl::new().with_last_branch_record(true)
        );
        merge(&mut vmcb02, &from.control, &CONTEXT);
        assert_eq!(
            vmcb02.control.virtualization_control,
            VirtualizationControl::new()
        );
    }

    #[test]
    fn the_registers_vmload_carries_are_not_copied() {
        // The registers `VMLOAD` carries are never copied: whatever the guest's
        // block holds there, the built block keeps what it had.
        let mut from = guest();
        from.save.fs.base = 0xDEAD_0000;
        from.save.kernel_gs_base = 0xBEEF_0000;
        let mut vmcb02 = Vmcb::zeroed();
        build(&mut vmcb02, &mut from, &CONTEXT);
        let empty = SaveArea::zeroed();
        assert_eq!(vmcb02.save.fs, empty.fs);
        assert_eq!(vmcb02.save.kernel_gs_base, 0);
    }
}
