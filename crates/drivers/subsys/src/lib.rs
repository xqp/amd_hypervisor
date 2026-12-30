//! PCI subsystem-identity overlay over the legacy configuration ports.
//!
//! A type-0 PCI function carries a subsystem identity at configuration offset
//! `0x2C` (Subsystem Vendor ID) and `0x2E` (Subsystem Device ID) — the OEM
//! board behind the chip. A program that enumerates the bus through the legacy
//! `CONFIG_ADDRESS`/`CONFIG_DATA` ports (`0xCF8`/`0xCFC`) can read that pair to
//! fingerprint the machine, on a path the ECAM traps do not cover because the
//! ports reach only the first 256 bytes of configuration space.
//!
//! This crate computes, once during bring-up, the replacement subsystem
//! identity for each function the overlay should answer for. The replacement is
//! derived deterministically from the real identity and
//! [`config::serial_seed`], the same way the Device Serial Number is spoofed,
//! so the machine shows one stable alternative board rather than a value that
//! changes between reads.
//!
//! # What is left alone
//!
//! Only type-0 endpoints are touched: offset `0x2C` is a subsystem identity
//! only on that header: on a bridge it is a prefetchable-memory limit, which
//! must pass through untouched. Display controllers are left alone too, because
//! a GPU driver may match its INF on the subsystem identity and would fail to
//! bind to a changed one. A function whose subsystem identity is all-zero or
//! all-ones carries no real board and is skipped.
//!
//! The port overlay itself lives in the exits crate, next to the handler for
//! the configuration ports; this crate only decides what it answers.

#![no_std]

#[cfg(test)]
extern crate std;

extern crate alloc;

use alloc::vec::Vec;

use log::info;
use pci::{Function, Pci, header::Layout};
use spoof::{Seed, bytes};

/// Base class of a display controller (a GPU), left untouched so its driver,
/// which may match on the subsystem identity, still binds.
const DISPLAY: u8 = 0x03;

/// Configuration offset of the subsystem identity on a type-0 header.
pub const SUBSYSTEM_OFFSET: u16 = 0x2C;

/// A guest-visible subsystem identity for one legacy (bus, device, function).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Target {
    /// Bus, device and function packed as the `CONFIG_ADDRESS` selector carries
    /// them: `bus << 8 | device << 3 | function`.
    pub key: u16,
    /// Replacement subsystem identity: Subsystem Vendor ID in the low 16 bits,
    /// Subsystem Device ID in the high 16 bits, the doubleword's byte order.
    pub subsystem: u32,
}

/// Packs bus, device and function the way the `CONFIG_ADDRESS` selector does.
#[must_use]
pub const fn key(bus: u8, device: u8, function: u8) -> u16 {
    (bus as u16) << 8 | ((device as u16 & 0x1F) << 3) | (function as u16 & 0x7)
}

/// Derives the replacement subsystem identity for `original`.
///
/// Returns `None` when `original` is all-zero or all-ones — neither carries a
/// real board. For any real identity the replacement is deterministic for
/// `(original, seed)`, distinct from `original`, and never all-zero or
/// all-ones.
#[must_use]
pub fn spoofed(original: u32, seed: &Seed) -> Option<u32> {
    if original == 0 || original == u32::MAX {
        return None;
    }
    let mut candidate = bytes(&original.to_le_bytes(), seed);
    let mut value = u32::from_le_bytes(candidate);
    if value == 0 || value == u32::MAX || value == original {
        candidate = bytes(&candidate, seed);
        value = u32::from_le_bytes(candidate);
    }
    Some(value)
}

/// Decides the subsystem identity the overlay should answer for one function,
/// returning `(original, replacement)` or `None` to leave the function alone.
///
/// A function is left alone unless it is a type-0 endpoint that is not a
/// display controller and carries a real subsystem identity — the same rule for
/// the legacy-port overlay and the ECAM overlay, so both answer identically and
/// a reader cannot tell the two paths apart. Offset `0x2C` is a subsystem
/// identity only on a type-0 header (a prefetchable-memory limit on a bridge),
/// and a display controller's driver may match its INF on the pair, so both are
/// excluded.
#[must_use]
pub fn subsystem(function: &Function, seed: &Seed) -> Option<(u32, u32)> {
    if !matches!(function.layout(), Layout::Endpoint) {
        return None;
    }
    if function.class().base() == DISPLAY {
        return None;
    }
    let original =
        u32::from(function.subsystem_vendor()) | u32::from(function.subsystem_device()) << 16;
    let replacement = spoofed(original, seed)?;
    Some((original, replacement))
}

/// Builds the overlay table: every type-0 endpoint that is not a display
/// controller and carries a real subsystem identity, with its replacement.
///
/// Called once during bring-up. The order follows the topology; the port
/// handler looks a selector up by its packed key.
#[must_use]
pub fn targets(pci: &Pci) -> Vec<Target> {
    let seed = config::serial_seed();
    let mut targets = Vec::new();
    for function in pci.topology().functions() {
        let Some((original, subsystem)) = subsystem(function, &seed) else {
            continue;
        };
        let address = function.address();
        info!(
            "subsys: {address} ({:04x}:{:04x}) subsystem {original:#010x} answers {subsystem:#010x}",
            function.vendor(),
            function.device(),
        );
        targets.push(Target {
            key: key(address.bus().get(), address.device(), address.function()),
            subsystem,
        });
    }
    targets
}

#[cfg(test)]
mod tests {
    use spoof::Seed;

    use super::{key, spoofed};

    const SEED: Seed = Seed::new([
        0x4d, 0x17, 0xc9, 0x83, 0x19, 0xf0, 0x9a, 0x00, 0x0b, 0x76, 0xe1, 0x38, 0xa9, 0x54, 0x2c,
        0xdf,
    ]);

    const OTHER: Seed = Seed::new([0xa5; 16]);

    #[test]
    fn spoofed_skips_absent_and_all_ones_and_is_deterministic() {
        assert_eq!(spoofed(0, &SEED), None);
        assert_eq!(spoofed(u32::MAX, &SEED), None);

        let original = 0x1043_8771_u32;
        let first = spoofed(original, &SEED).expect("real subsystem spoofs");
        let second = spoofed(original, &SEED).expect("deterministic");
        let other = spoofed(original, &OTHER).expect("other seed spoofs");

        assert_eq!(first, second);
        assert_ne!(first, original);
        assert_ne!(first, 0);
        assert_ne!(first, u32::MAX);
        assert_ne!(first, other);
    }

    #[test]
    fn key_packs_like_the_config_address_selector() {
        assert_eq!(key(0, 0, 0), 0x0000);
        assert_eq!(key(0x80, 0x1F, 0x7), 0x80FF);
        assert_eq!(key(0x01, 0x02, 0x3), 0x0113);
        // Device and function are masked to their architectural widths.
        assert_eq!(key(0xFF, 0xFF, 0xFF), 0xFFFF);
    }
}
