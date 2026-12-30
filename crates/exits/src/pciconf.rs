//! Capture-only observation of the guest's legacy PCI configuration accesses.
//!
//! A guest reaches the first 256 bytes of a function's configuration space
//! through the pair of ports `CONFIG_ADDRESS` (`0xCF8`) and `CONFIG_DATA`
//! (`0xCFC`): a doubleword written to `0xCF8` selects a bus, device, function
//! and register, and the data then appears at `0xCFC`. The hypervisor forwards
//! both ports unchanged — this only looks on, logging which function and offset
//! each read names, to learn what a program fingerprints before any of it is
//! spoofed on this path. Nothing here changes what the guest reads.
//!
//! The ports are only trapped at all when the image is built with the
//! `pciconf-capture` feature ([`config::PCICONF_CAPTURE`]); otherwise the guest
//! reaches configuration space with no exit and this module does nothing.
//!
//! # Bounded and O(1)
//!
//! A read sets one bit of a doubleword-offset bitmap and, while a small budget
//! lasts, logs one line. Both are a single atomic operation, so the capture
//! adds no cost that grows with how much the guest reads, and once the budget
//! is spent the path is a bitmap set and one load — the same discipline the PMU
//! capture trap keeps, so observation never throttles a booting guest.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use log::info;
use partition::Partition;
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

/// How many reads are logged in full before only the offset bitmap is kept, so
/// a guest that polls configuration space forever cannot fill the log.
const LOG_BUDGET: u32 = 512;

/// Which doubleword offsets (bit `n` is bytes `[4n .. 4n+4)`, so the whole
/// 256-byte legacy space) the guest has read, across every function.
static OFFSETS: AtomicU64 = AtomicU64::new(0);

/// How many more reads to log in full.
static BUDGET: AtomicU32 = AtomicU32::new(LOG_BUDGET);

/// Traps the configuration ports in `partition`'s permission map, so the guest
/// exits on every access to them and [`observe_input`] can look on.
///
/// Does nothing unless the image is built with the `pciconf-capture` feature.
/// Called once during bring-up, before any processor attaches, as every port
/// interception is.
pub fn intercept(partition: &mut Partition) {
    if !config::PCICONF_CAPTURE {
        return;
    }
    // 0xCF8..=0xCFF: the selector doubleword and the four-byte data window.
    if let Some(range) = IoRange::new(ADDRESS_PORT, 8) {
        partition.intercept_ports(range);
    }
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
