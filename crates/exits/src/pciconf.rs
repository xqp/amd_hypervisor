//! The guest's legacy PCI configuration accesses: observing them, and
//! overlaying a spoofed subsystem identity on them.
//!
//! A guest reaches the first 256 bytes of a function's configuration space
//! through the pair of ports `CONFIG_ADDRESS` (`0xCF8`) and `CONFIG_DATA`
//! (`0xCFC`): a doubleword written to `0xCF8` selects a bus, device, function
//! and register, and the data then appears at `0xCFC`. Trapping the ports lets
//! this module either look on or answer in hardware's place.
//!
//! Two independent build features drive it; the ports are trapped if either is
//! on, and the guest reaches configuration space with no exit if neither is:
//!
//! - [`config::PCICONF_CAPTURE`] logs which function and offset each read
//!   names, forwarding the access unchanged, to learn what a program
//!   fingerprints before anything is spoofed on this path.
//! - [`config::PCICONF_SPOOF`] overlays a seed-derived subsystem identity over
//!   reads of offset `0x2C`, from the table [`arm`] is given during bring-up,
//!   and forwards every other access unchanged.
//!
//! # Bounded and O(1)
//!
//! A captured read sets one bit of a doubleword-offset bitmap and, while a
//! small budget lasts, logs one line — both a single atomic operation, so
//! observation never throttles a booting guest, the same discipline the PMU
//! capture trap keeps. The overlay only looks its table up for a read of the
//! subsystem doubleword, and forwards everything else after one comparison.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use log::{info, warn};
use partition::Partition;
use spin::Once;
use svm::permissions::{IoRange, IoWidth};
use x86_64::instructions::port::Port;

/// `CONFIG_ADDRESS`, the selector port: a doubleword naming the register a
/// `CONFIG_DATA` access then reaches.
const ADDRESS_PORT: u16 = 0xCF8;

/// `CONFIG_DATA`, the four-byte data window a selected register appears at.
const DATA_PORT: u16 = 0xCFC;

/// Bit that marks a selector as a configuration cycle rather than an ordinary
/// I/O access to the same ports.
const ENABLE: u32 = 1 << 31;

/// Configuration offset of the subsystem identity on a type-0 header — the only
/// doubleword the overlay answers.
const SUBSYSTEM_OFFSET: u32 = 0x2C;

/// The most functions the subsystem overlay holds. A machine has far fewer
/// type-0 endpoints than this; any beyond it keep their real identity.
const MAX_TARGETS: usize = 256;

/// How many reads are logged in full before only the offset bitmap is kept, so
/// a guest that polls configuration space forever cannot fill the log.
const LOG_BUDGET: u32 = 512;

/// Which doubleword offsets (bit `n` is bytes `[4n .. 4n+4)`, so the whole
/// 256-byte legacy space) the guest has read, across every function.
static OFFSETS: AtomicU64 = AtomicU64::new(0);

/// How many more reads to log in full.
static BUDGET: AtomicU32 = AtomicU32::new(LOG_BUDGET);

/// The subsystem identities the overlay answers with, by packed selector key.
/// Filled once by [`arm`] during bring-up and only read once a guest runs.
static TABLE: Once<Overlay> = Once::new();

/// A fixed-size lookup of `(packed selector key, replacement subsystem)` pairs,
/// in a static so the overlay needs no allocation on the access path.
struct Overlay {
    entries: [(u16, u32); MAX_TARGETS],
    len: usize,
}

impl Overlay {
    /// The replacement subsystem identity for `key`, or `None` if the function
    /// is not one the overlay answers for.
    fn lookup(&self, key: u16) -> Option<u32> {
        self.entries[..self.len]
            .iter()
            .find(|entry| entry.0 == key)
            .map(|entry| entry.1)
    }
}

/// Traps the configuration ports in `partition`'s permission map, so the guest
/// exits on every access to them and [`observe_input`] / [`overlay_input`] can
/// act.
///
/// Does nothing unless the image is built with the `pciconf-capture` or
/// `pciconf-spoof` feature. Called once during bring-up, before any processor
/// attaches, as every port interception is.
pub fn intercept(partition: &mut Partition) {
    if !config::PCICONF_CAPTURE && !config::PCICONF_SPOOF {
        return;
    }
    // 0xCF8..=0xCFF: the selector doubleword and the four-byte data window.
    if let Some(range) = IoRange::new(ADDRESS_PORT, 8) {
        partition.intercept_ports(range);
    }
}

/// Installs the subsystem overlay table, each entry a `(packed selector key,
/// replacement subsystem)` pair as `subsys::Target` carries it.
///
/// Called once during bring-up when the `pciconf-spoof` feature is on, before
/// any processor attaches. A later call has no effect: the table is write-once.
pub fn arm(targets: &[(u16, u32)]) {
    TABLE.call_once(|| {
        let mut overlay = Overlay {
            entries: [(0, 0); MAX_TARGETS],
            len: 0,
        };
        for &entry in targets.iter().take(MAX_TARGETS) {
            overlay.entries[overlay.len] = entry;
            overlay.len += 1;
        }
        if targets.len() > MAX_TARGETS {
            warn!(
                "pciconf: {} subsystem targets exceed the {MAX_TARGETS} the overlay holds; the rest keep their real identity",
                targets.len()
            );
        }
        overlay
    });
}

/// Packs a selector's bus, device and function into the overlay's lookup key,
/// the way `subsys::key` does.
const fn selector_key(selector: u32) -> u16 {
    let bus = ((selector >> 16) & 0xFF) as u16;
    let device = ((selector >> 11) & 0x1F) as u16;
    let function = ((selector >> 8) & 0x7) as u16;
    (bus << 8) | (device << 3) | function
}

/// Answers a read of a configuration port from the subsystem overlay, or `None`
/// to leave the access to pass through to hardware unchanged.
///
/// Returns `None` unless the image is built with the `pciconf-spoof` feature,
/// the selected register is the subsystem doubleword (offset `0x2C`), the read
/// lies wholly inside it, and the selected function is one the table answers
/// for. The returned value is the requested lane of the replacement doubleword.
pub(crate) fn overlay_input(port: u16, width: IoWidth) -> Option<u32> {
    if !config::PCICONF_SPOOF || !(DATA_PORT..ADDRESS_PORT + 8).contains(&port) {
        return None;
    }
    let table = TABLE.get()?;
    // SAFETY: as in `observe_input` — reading the selector port has no effect.
    let selector = unsafe { Port::<u32>::new(ADDRESS_PORT).read() };
    if selector & ENABLE == 0 || selector & 0xFC != SUBSYSTEM_OFFSET {
        return None;
    }
    let lane = port - DATA_PORT;
    let span = u16::from(width_bytes(width));
    if lane + span > 4 {
        // A read straddling out of the subsystem doubleword keeps hardware's
        // bytes rather than mixing in part of the replacement.
        return None;
    }
    let subsystem = table.lookup(selector_key(selector))?;
    let value = subsystem >> (u32::from(lane) * 8);
    Some(match width {
        IoWidth::Byte => value & 0xFF,
        IoWidth::Word => value & 0xFFFF,
        IoWidth::Dword => value,
    })
}

/// Observes a read of a configuration port, which the caller has already passed
/// through to hardware unchanged.
///
/// Does nothing unless the image is built with the `pciconf-capture` feature,
/// and nothing for a read of `CONFIG_ADDRESS` itself, which names no register.
pub(crate) fn observe_input(port: u16, width: IoWidth) {
    if !config::PCICONF_CAPTURE || !(DATA_PORT..ADDRESS_PORT + 8).contains(&port) {
        return;
    }
    // The selector the guest wrote is still in the hardware port it just set, so
    // reading it back names the function and register this data read refers to.
    // SAFETY: 0xCF8 is the configuration selector port; reading it has no effect
    // on any device, and pulzar runs at ring zero where port access is allowed.
    let selector = unsafe { Port::<u32>::new(ADDRESS_PORT).read() };
    if selector & ENABLE == 0 {
        return;
    }
    let bus = (selector >> 16) & 0xFF;
    let device = (selector >> 11) & 0x1F;
    let function = (selector >> 8) & 0x7;
    let offset = (selector & 0xFC) | u32::from(port - DATA_PORT);
    // Every doubleword offset the guest has not read before is logged, so the
    // distinct set of registers it reads always appears (at most 64 such lines);
    // a bounded budget of further reads is logged on top, to show repetition.
    let bit = 1u64 << (offset / 4);
    let first_seen = OFFSETS.fetch_or(bit, Ordering::Relaxed) & bit == 0;
    let sampled = BUDGET
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |left| {
            left.checked_sub(1)
        })
        .is_ok();
    if first_seen || sampled {
        info!(
            "pciconf: guest read seg0 bus {bus:#04x} dev {device:#x} fn {function} off {offset:#04x} width {}",
            width_bytes(width)
        );
    }
}

/// How many bytes a read of the given width is.
const fn width_bytes(width: IoWidth) -> u8 {
    match width {
        IoWidth::Byte => 1,
        IoWidth::Word => 2,
        IoWidth::Dword => 4,
    }
}
