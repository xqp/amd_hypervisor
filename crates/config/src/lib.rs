//! The machine's own choices, recorded where every part of the hypervisor can
//! read them.
//!
//! Some decisions belong to no subsystem: they are the owner's answers to
//! what this machine should be, and the parts of the hypervisor that act on
//! them should be reading one value rather than each carrying its own copy.
//! Today there is one value of that kind — the seed the identify transforms
//! are keyed by — and it is compiled in, because a machine with no readable
//! storage of its own yet has nowhere else for it to live. Beside it are the
//! choices about what the image itself contains, which are constants for the
//! reason given below.
//!
//! # What is deliberately not here
//!
//! No accessor per value, no loading, no precedence rules. The day
//! configuration is read off a disk, this crate grows the reader and the
//! disk's layout — and the callers keep calling the same functions, which is
//! the reason the answers are behind functions rather than constants.
//!
//! # What is a constant, and why
//!
//! A choice about what the image *contains* is not configuration a disk could
//! change: it decides which code is compiled at all and how much memory is
//! set aside at bring-up, before anything could be read. Those are constants,
//! each one selected by a cargo feature of this crate so that a build chooses
//! it without a source edit, and the code that does not apply is folded away
//! wherever it is tested.
//!
//! # What a boot can choose
//!
//! Some of what the image contains it can also do without, and whoever starts
//! the machine may say so in the loader's menu. [`choose`] takes that answer in
//! once, before anything has asked, and [`avic`], [`pmu`], [`nested`], [`vtpm`]
//! and [`xhci`] give it: each is its constant and the choice, so an image built
//! without a part still has the code for it folded away.

#![no_std]

use core::sync::atomic::{AtomicU32, Ordering};

use handoff::Switches;
use spoof::Seed;

/// The seed a machine's identify responses are spoofed with.
///
/// Same seed, same spoofed identities on every boot; a different seed,
/// different identities with no relation between them. It is compiled in
/// for now, so every machine running this build shares one — the disk-loaded
/// configuration that gives each machine its own is the crate's next shape,
/// and this function is the seam it arrives through.
#[must_use]
pub fn serial_seed() -> Seed {
    Seed::new([
        0x4d, 0x17, 0xc9, 0x83, 0x19, 0xf0, 0x9a, 0x00, 0x0b, 0x76, 0xe1, 0x38, 0xa9, 0x54, 0x2c,
        0xdf,
    ])
}

/// The switches this image offers: every one whose part it was built with.
pub const OFFERED: Switches = {
    let mut offered = Switches::empty();
    if AVIC {
        offered = offered.union(Switches::AVIC);
    }
    if PMU {
        offered = offered.union(Switches::PMU);
    }
    if NESTED {
        offered = offered.union(Switches::NESTED);
    }
    if VTPM {
        offered = offered.union(Switches::VTPM);
    }
    if XHCI {
        offered = offered.union(Switches::XHCI);
    }
    offered
};

/// The switches this boot goes with. All of them until [`choose`] is told
/// otherwise, which is what the image was built as.
static CHOSEN: AtomicU32 = AtomicU32::new(Switches::all().bits());

/// Takes in the switches this boot goes with.
///
/// Before anything asks for one, and before any other processor is started:
/// what depends on a switch is set up by its answer and never again.
pub fn choose(switches: Switches) {
    CHOSEN.store(switches.bits(), Ordering::Relaxed);
}

/// Whether this boot goes with `switch`.
///
/// Relaxed, because the one store is made before there is another processor to
/// read it: this is a plain load, which the exit path can afford.
#[inline]
fn chosen(switch: Switches) -> bool {
    CHOSEN.load(Ordering::Relaxed) & switch.bits() != 0
}

/// Whether the machine's hardware may deliver the guest's interrupts itself in
/// this boot.
#[inline]
#[must_use]
pub fn avic() -> bool {
    AVIC && chosen(Switches::AVIC)
}

/// Whether the guest's performance counters are kept for it in this boot.
#[inline]
#[must_use]
pub fn pmu() -> bool {
    PMU && chosen(Switches::PMU)
}

/// Whether the guest may run guests of its own in this boot.
#[inline]
#[must_use]
pub fn nested() -> bool {
    NESTED && chosen(Switches::NESTED)
}

/// Whether the guest is given the hypervisor's own TPM in this boot.
#[inline]
#[must_use]
pub fn vtpm() -> bool {
    VTPM && chosen(Switches::VTPM)
}

/// Whether the machine's xHCI host controllers are taken over in this boot.
#[inline]
#[must_use]
pub fn xhci() -> bool {
    XHCI && chosen(Switches::XHCI)
}

/// Whether the guest may use the virtualization extension itself, running
/// guests of its own under this hypervisor.
///
/// On whenever `nested-base`, any granular `nested-*` feature, or `nested` is
/// enabled. Off, the guest is shown a machine whose firmware disabled the
/// extension, exactly as without this constant.
pub const NESTED: bool = cfg!(feature = "nested-base");

/// Whether the guest's guests may use nested paging, backed by composed nested
/// page tables.
pub const NESTED_NPT: bool = cfg!(feature = "nested-npt");

/// Whether the guest is told of the guest-mode execute trap on composed nested
/// page tables. Requires [`NESTED_NPT`].
pub const NESTED_GMET: bool = cfg!(feature = "nested-gmet");

/// Whether the guest is told of supervisor shadow-stack checks on composed
/// nested page tables. Requires [`NESTED_NPT`].
pub const NESTED_SSS: bool = cfg!(feature = "nested-sss");

/// Whether the guest is told of next-RIP save for its guests.
pub const NESTED_NEXT_RIP: bool = cfg!(feature = "nested-next-rip");

/// Whether the guest is told of last-branch-record virtualization for its
/// guests.
pub const NESTED_LBR: bool = cfg!(feature = "nested-lbr");

/// Whether the guest is told of VMCB clean bits for its guests.
pub const NESTED_VMCB_CLEAN: bool = cfg!(feature = "nested-vmcb-clean");

/// Whether the guest is told of per-ASID TLB flushes for its guests.
pub const NESTED_FLUSH_BY_ASID: bool = cfg!(feature = "nested-flush-by-asid");

/// Whether the guest is told of decode assists for its guests.
pub const NESTED_DECODE_ASSISTS: bool = cfg!(feature = "nested-decode-assists");

/// Whether the guest is told of the PAUSE intercept filter for its guests.
pub const NESTED_PAUSE_FILTER: bool = cfg!(feature = "nested-pause-filter");

/// Whether the guest is told of the PAUSE intercept filter threshold for its
/// guests. Requires [`NESTED_PAUSE_FILTER`].
pub const NESTED_PAUSE_FILTER_THRESHOLD: bool = cfg!(feature = "nested-pause-filter-threshold");

/// Whether the guest is told of virtual GIF for its guests.
pub const NESTED_VGIF: bool = cfg!(feature = "nested-vgif");

/// Whether the guest is told of virtual NMI for its guests.
pub const NESTED_VNMI: bool = cfg!(feature = "nested-vnmi");

const _: () = {
    assert!(!NESTED_NPT || NESTED, "nested-npt requires nested-base");
    assert!(
        !NESTED_GMET || NESTED_NPT,
        "nested-gmet requires nested-npt"
    );
    assert!(!NESTED_SSS || NESTED_NPT, "nested-sss requires nested-npt");
    assert!(
        !NESTED_NEXT_RIP || NESTED,
        "nested-next-rip requires nested-base"
    );
    assert!(!NESTED_LBR || NESTED, "nested-lbr requires nested-base");
    assert!(
        !NESTED_VMCB_CLEAN || NESTED,
        "nested-vmcb-clean requires nested-base"
    );
    assert!(
        !NESTED_FLUSH_BY_ASID || NESTED,
        "nested-flush-by-asid requires nested-base"
    );
    assert!(
        !NESTED_DECODE_ASSISTS || NESTED,
        "nested-decode-assists requires nested-base"
    );
    assert!(
        !NESTED_PAUSE_FILTER || NESTED,
        "nested-pause-filter requires nested-base"
    );
    assert!(
        !NESTED_PAUSE_FILTER_THRESHOLD || NESTED_PAUSE_FILTER,
        "nested-pause-filter-threshold requires nested-pause-filter"
    );
    assert!(!NESTED_VGIF || NESTED, "nested-vgif requires nested-base");
    assert!(!NESTED_VNMI || NESTED, "nested-vnmi requires nested-base");
};

/// Whether the guest is given a TPM 2.0 of this hypervisor's own, taking over
/// the interface the machine's firmware described.
///
/// Off unless the image is built with the `vtpm` feature. Off, the machine's
/// TPM, if it has one, stays exactly as the firmware left it.
pub const VTPM: bool = cfg!(feature = "vtpm");

/// Whether the machine's xHCI host controllers are taken over, so that input
/// can be injected into what the guest sees of its USB devices.
///
/// Off unless the image is built with the `xhci` feature. Off, the controllers
/// stay exactly as the firmware left them.
pub const XHCI: bool = cfg!(feature = "xhci");

/// Whether the guest-invisible live hypervisor overlay is compiled into the
/// image.
///
/// Off unless the image is built with the `overlay` feature.
pub const OVERLAY: bool = cfg!(feature = "overlay");

/// Whether the guest's DIMM identities are spoofed through `SMBus` and SMBIOS
/// memory-device records.
///
/// On unless the image is built with the `dimm` feature. Off, no `SMBus`
/// controller is probed or intercepted, and the original SPD and SMBIOS
/// memory-device serials remain unchanged.
pub const DIMM: bool = !cfg!(feature = "dimm");

/// Whether the guest's legacy PCI configuration accesses are observed: every
/// read through the `CONFIG_ADDRESS`/`CONFIG_DATA` ports (`0xCF8`/`0xCFC`) is
/// logged by the function and offset it names, without changing what the guest
/// reads.
///
/// Off unless the image is built with the `pciconf-capture` feature. This is
/// reconnaissance — it forwards every access unchanged — to learn which
/// configuration fields a program reads before anything is spoofed on that
/// path.
pub const PCICONF_CAPTURE: bool = cfg!(feature = "pciconf-capture");

/// Whether a spoofed subsystem identity is overlaid over the legacy PCI
/// configuration ports.
///
/// Off unless the image is built with the `pciconf-spoof` feature. On, a read
/// of config offset `0x2C` (Subsystem Vendor/Device ID) through the
/// `CONFIG_ADDRESS`/`CONFIG_DATA` ports answers with a seed-derived replacement
/// for every type-0 endpoint that is not a display controller; the GPU and
/// every bridge are left alone so their drivers still bind.
pub const PCICONF_SPOOF: bool = cfg!(feature = "pciconf-spoof");

/// Whether the guest is trusted with the machine: the memory commands of the
/// debugging interface may address the physical memory of the guest it runs
/// under, and the machine's own with no tables in between, which includes the
/// hypervisor's.
///
/// Off unless the image is built with the `trusted-guest` feature. Off, a
/// guest can use those commands on its own memory and nothing else.
pub const TRUSTED_GUEST: bool = cfg!(feature = "trusted-guest");

/// Whether the guest's performance counters are kept for it: their selects
/// and controls answered here, so that they count only what the guest runs.
///
/// On unless the image is built with the `pmu-passthrough` feature. Off, the
/// guest reaches the machine's counters with no exit, and they count whatever
/// the processor runs while they are armed — this hypervisor included.
pub const PMU: bool = !cfg!(feature = "pmu-passthrough");

/// Whether the machine's hardware may deliver the guest's interrupts itself.
///
/// On unless the image is built with the `no-avic` feature. Off, the hardware
/// is never given the guest's controllers, and every interrupt is delivered by
/// this hypervisor from the emulated controllers.
pub const AVIC: bool = !cfg!(feature = "no-avic");

/// Whether the portal shadows firmware's `SecureBoot` and `SetupMode` variable
/// reads, so the guest sees `SecureBoot` as `1` and `SetupMode` as `0`.
///
/// On unless the image is built with the `no-variable-spoof` feature. Off, the
/// portal's reads are declined and firmware answers them with its own values.
/// It is turned off where firmware keeps its variable cache somewhere the
/// one-byte shadow cannot detach — under OVMF the source is not ordinary
/// writable guest RAM, and arming the trap there disturbs the guest's boot
/// rather than spoofing anything.
pub const VARIABLE_SPOOF: bool = !cfg!(feature = "no-variable-spoof");

/// Whether a stop is reported: every processor records its guest's last
/// entries and exits as it goes, and when the machine has to stop, the other
/// processors are frozen and the report is drawn on whatever screen can be
/// taken over. The guest's shutdowns and double faults are intercepted to be
/// reported too.
///
/// On unless the image is built with the `no-crash` feature. Off, nothing is
/// recorded on the way into or out of the guest, a stop halts only the
/// processor it happens on after one line to the port, and a guest's triple
/// fault resets the machine.
pub const CRASH: bool = !cfg!(feature = "no-crash");
