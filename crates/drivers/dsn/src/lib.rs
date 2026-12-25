//! PCI Express Device Serial Number (DSN) interposition over ECAM.
//!
//! PCI Express functions may carry an eight-byte globally unique serial number
//! in Extended Capability `0x0003` (Device Serial Number), sitting at bytes
//! `[cap + 4 .. cap + 12)` inside the function's 4 KiB ECAM configuration page.
//! Because extended configuration space is reached through ECAM memory-mapped
//! I/O, trapping that 4 KiB page in L0 nested page tables answers every read of
//! the serial number consistently from [`config::serial_seed`] for firmware,
//! L1, and any nested L2 guest alike — composed L2 nested tables inherit L0's
//! interposed regions automatically.
//!
//! # Cost model
//!
//! Only functions that actually publish a non-trivial DSN capability have their
//! single 4 KiB ECAM page trapped; every other `PCIe` function and every BAR
//! (data path, interrupts, DMA) stays untouched. On a trapped ECAM page:
//!
//! - Reads and writes outside `[cap + 4 .. cap + 12)` pass straight through to
//!   the underlying hardware mapping (`Hardware::Reached` / `Commit::Hardware`)
//!   after two integer bounds checks.
//! - Reads wholly inside `[cap + 4 .. cap + 12)` answer directly out of the
//!   cached 8-byte replacement without touching the uncached ECAM mapping.
//! - Reads straddling the DSN boundary read hardware once and overlay only the
//!   bytes that fall inside the serial field.
//!
//! # Failing open
//!
//! Registration runs per function during bring-up before the first guest entry.
//! If a function's ECAM page cannot be trapped, a warning is logged and that
//! function is left alone so the machine still boots.

#![no_std]

extern crate alloc;
#[cfg(test)]
extern crate std;

#[cfg(test)]
mod bench;

use alloc::boxed::Box;

use emulate::{Capability, Commit, Data, Device, Hardware, Read, Region, Trap, Width, Write};
use log::{info, warn};
use npt::Change;
use paging::AddressSpace;
use partition::Partition;
use pci::{Function, Offset, Pci};
use spoof::Seed;

/// Bytes of one `PCIe` function's ECAM configuration space.
pub const PAGE_BYTES: u64 = 0x1000;

/// First byte of `PCIe` extended configuration space.
const EXTENDED_START: u16 = 0x0100;

/// Byte offset of the 64-bit serial field from the start of capability
/// `0x0003`.
pub const SERIAL_OFFSET: u16 = 4;

/// Bytes of the `PCIe` Device Serial Number register pair (Lower DW + Upper
/// DW).
pub const SERIAL_BYTES: usize = 8;

/// Total bytes of the `PCIe` Device Serial Number Extended Capability (header +
/// serial).
const CAPABILITY_BYTES: u16 = SERIAL_OFFSET + 8;

/// Derives the replacement 64-bit `PCIe` Device Serial Number for `original`.
///
/// Returns `None` when `original` is all zeroes or all ones — both encodings
/// carry no real device identity and are not worth trapping an ECAM page over.
/// For any real serial, the replacement is deterministic for `(original,
/// seed)`, distinct from `original`, and never all zeroes or all ones.
#[must_use]
pub fn spoofed(original: u64, seed: &Seed) -> Option<u64> {
    if original == 0 || original == u64::MAX {
        return None;
    }
    let original_bytes = original.to_le_bytes();
    let mut candidate = spoof::bytes(&original_bytes, seed);
    let mut value = u64::from_le_bytes(candidate);
    if value == 0 || value == u64::MAX || value == original {
        candidate = spoof::bytes(&candidate, seed);
        value = u64::from_le_bytes(candidate);
    }
    Some(value)
}

/// One `PCIe` function's 4 KiB ECAM configuration page with its DSN replaced.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConfigPage {
    /// Byte offset inside the 4 KiB page where the 8-byte serial starts (`cap +
    /// 4`).
    dsn_offset: u16,
    /// Little-endian replacement bytes for `[dsn_offset .. dsn_offset + 8)`.
    replacement: [u8; SERIAL_BYTES],
}

impl ConfigPage {
    /// Builds a config-page handler for a DSN capability starting at
    /// `capability`.
    ///
    /// Returns `None` if `capability` is outside extended configuration space,
    /// misaligned, overflows the 4 KiB ECAM page, or if `original` carries no
    /// real serial number.
    #[must_use]
    pub fn new(capability: Offset, original: u64, seed: &Seed) -> Option<Self> {
        let cap = capability.get();
        if cap < EXTENDED_START || !cap.is_multiple_of(4) {
            return None;
        }
        let cap_end = cap.checked_add(CAPABILITY_BYTES)?;
        if u64::from(cap_end) > PAGE_BYTES {
            return None;
        }
        let replacement = spoofed(original, seed)?.to_le_bytes();
        Some(Self {
            dsn_offset: cap + SERIAL_OFFSET,
            replacement,
        })
    }

    /// Byte offset inside the 4 KiB ECAM page where the 8-byte serial begins.
    #[must_use]
    pub const fn dsn_offset(&self) -> u16 {
        self.dsn_offset
    }

    /// Replacement 64-bit Device Serial Number shown to the guest.
    #[must_use]
    pub const fn replacement(&self) -> u64 {
        u64::from_le_bytes(self.replacement)
    }

    /// Answers one scalar read of `width` bytes at `offset` within the ECAM
    /// page.
    ///
    /// `hardware` is invoked only when the access reads at least one byte
    /// outside the 8-byte DSN field; reads contained completely inside the DSN
    /// field avoid touching the uncached ECAM mapping altogether.
    #[must_use]
    pub fn read_register(
        &self,
        offset: u64,
        width: Width,
        hardware: impl FnOnce() -> Option<Data>,
    ) -> Data {
        let len = width.bytes() as u64;
        let end = offset.saturating_add(len);
        let dsn_start = u64::from(self.dsn_offset);
        let dsn_end = dsn_start + SERIAL_BYTES as u64;

        // Fast path: access does not touch the 8-byte DSN field at all.
        if end <= dsn_start || offset >= dsn_end {
            return hardware().unwrap_or_else(|| Data::from_u64(0, width));
        }

        // Pure DSN read: answer directly from cached replacement without MMIO.
        if offset >= dsn_start && end <= dsn_end {
            let start_idx = usize::try_from(offset - dsn_start).unwrap_or(0);
            let mut value = 0_u64;
            for pos in 0..width.bytes() {
                value |= u64::from(self.replacement[start_idx + pos]) << (pos * 8);
            }
            return Data::from_u64(value, width);
        }

        // Straddling read: keep hardware bytes outside the DSN field and overlay
        // the replacement bytes inside it.
        let mut bytes = [0_u8; 16];
        if let Some(real) = hardware() {
            let real = real.bytes();
            bytes[..real.len()].copy_from_slice(real);
        }
        for (pos, slot) in bytes.iter_mut().enumerate().take(width.bytes()) {
            let absolute = offset + pos as u64;
            if let Some(within) = absolute.checked_sub(dsn_start)
                && let Ok(within) = usize::try_from(within)
                && let Some(&byte) = self.replacement.get(within)
            {
                *slot = byte;
            }
        }
        match width {
            Width::Vector => Data::vector_from(bytes),
            width => {
                let mut value = 0_u64;
                for (pos, byte) in bytes.iter().enumerate().take(width.bytes()) {
                    value |= u64::from(*byte) << (pos * 8);
                }
                Data::from_u64(value, width)
            }
        }
    }
}

impl Device for ConfigPage {
    fn capability(&self) -> Capability {
        Capability::scalar()
    }

    fn hardware(&self) -> Hardware {
        Hardware::Reached
    }

    fn read(&self, access: Read<'_>) -> Data {
        self.read_register(access.offset(), access.width(), || access.hardware())
    }

    fn write(&self, _access: Write<'_>) -> Commit {
        // The PCIe DSN capability is architecturally read-only, while every
        // other writable register on the ECAM page (command, status, MSI-X,
        // PMCSR, AER) belongs to hardware.
        Commit::Hardware
    }
}

/// Builds the interposition region for `function` if it exposes a real `PCIe`
/// DSN over ECAM, returning the region alongside `(original, replacement)`.
#[must_use]
pub fn region(function: &Function, seed: &Seed) -> Option<(Region, u64, u64)> {
    let gpa = function.phys()?;
    if !gpa.as_u64().is_multiple_of(PAGE_BYTES) {
        return None;
    }
    let capability = function.capabilities().serial_number()?;
    let original = function.serial()?;
    let page = ConfigPage::new(capability, original, seed)?;
    let replacement = page.replacement();
    let region = Region {
        gpa,
        bytes: PAGE_BYTES,
        trap: Some(Trap::Everything),
        device: Box::new(page),
    };
    Some((region, original, replacement))
}

/// Interposes the ECAM page of every `PCIe` function that advertises a real
/// Device Serial Number, returning the nested-table change to discharge.
///
/// Called once during bring-up before the first guest entry so firmware, L1,
/// and every composed L2 guest observe only the spoofed serial numbers. Fails
/// open per function if any registration is refused.
pub fn interpose(space: &mut AddressSpace, partition: &Partition, pci: &Pci) -> Change {
    let seed = config::serial_seed();
    let mut owed = Change::None;
    let mut taken = 0_u32;

    for function in pci.topology().functions() {
        let Some((region, original, replacement)) = region(function, &seed) else {
            continue;
        };
        let gpa = region.gpa;
        match partition.interpose(space, [region]) {
            Ok(change) => {
                owed = owed.and(change);
                taken += 1;
                info!(
                    "dsn: {} ({:04x}:{:04x}) ECAM at {:#x} answers {:#018x} in place of {:#018x}",
                    function.address(),
                    function.vendor(),
                    function.device(),
                    gpa.as_u64(),
                    replacement,
                    original,
                );
            }
            Err(error) => {
                warn!(
                    "dsn: {} ECAM at {:#x} was left alone: {error}",
                    function.address(),
                    gpa.as_u64(),
                );
            }
        }
    }

    if taken == 0 {
        info!("dsn: no PCIe device serial number capabilities to interpose");
    } else {
        info!("dsn: interposed {taken} PCIe function ECAM page(s)");
    }
    owed
}

#[cfg(test)]
mod tests {
    use emulate::{Data, Width};
    use pci::Offset;
    use spoof::Seed;

    use super::{ConfigPage, PAGE_BYTES, SERIAL_OFFSET, spoofed};

    const SEED: Seed = Seed::new([
        0x4d, 0x17, 0xc9, 0x83, 0x19, 0xf0, 0x9a, 0x00, 0x0b, 0x76, 0xe1, 0x38, 0xa9, 0x54, 0x2c,
        0xdf,
    ]);

    const OTHER: Seed = Seed::new([0xa5; 16]);

    fn hw_from(page: &[u8; 4096], offset: u64, width: Width) -> Data {
        let start = usize::try_from(offset).expect("offset fits usize");
        let mut value = 0_u64;
        for pos in 0..width.bytes() {
            value |= u64::from(page[start + pos]) << (pos * 8);
        }
        Data::from_u64(value, width)
    }

    #[test]
    fn spoofed_skips_absent_and_all_ones_and_is_deterministic() {
        assert_eq!(spoofed(0, &SEED), None);
        assert_eq!(spoofed(u64::MAX, &SEED), None);

        let original = 0x1122_3344_5566_7788_u64;
        let first = spoofed(original, &SEED).expect("real serial spoofs");
        let second = spoofed(original, &SEED).expect("deterministic");
        let other = spoofed(original, &OTHER).expect("other seed spoofs");

        assert_eq!(first, second);
        assert_ne!(first, original);
        assert_ne!(first, 0);
        assert_ne!(first, u64::MAX);
        assert_ne!(first, other);
    }

    #[test]
    fn config_page_rejects_invalid_capability_offsets() {
        let original = 0xdead_beef_cafe_babe_u64;
        assert!(ConfigPage::new(Offset::new(0x0FC), original, &SEED).is_none());
        assert!(ConfigPage::new(Offset::new(0x102), original, &SEED).is_none());
        assert!(ConfigPage::new(Offset::new(0xFF8), original, &SEED).is_none());
        assert!(ConfigPage::new(Offset::new(0xFF4), original, &SEED).is_some());
        assert!(ConfigPage::new(Offset::new(0x140), 0, &SEED).is_none());
        assert!(ConfigPage::new(Offset::new(0x140), u64::MAX, &SEED).is_none());
    }

    #[test]
    fn pure_dsn_reads_never_touch_hardware_and_match_little_endian() {
        let cap = Offset::new(0x140);
        let original = 0x0123_4567_89ab_cdef_u64;
        let page = ConfigPage::new(cap, original, &SEED).expect("valid page");
        let expected = page.replacement().to_le_bytes();
        let dsn = u64::from(cap.get() + SERIAL_OFFSET);

        for width in [Width::Byte, Width::Word, Width::Long, Width::Quad] {
            let step = width.bytes() as u64;
            let mut offset = dsn;
            while offset + step <= dsn + 8 {
                let got = page.read_register(offset, width, || {
                    panic!("pure DSN read at {offset:#x} must not touch hardware");
                });
                let idx = usize::try_from(offset - dsn).expect("in range");
                assert_eq!(got.bytes(), &expected[idx..idx + width.bytes()]);
                offset += step;
            }
        }
    }

    #[test]
    fn passthrough_and_straddling_reads_preserve_surrounding_ecam_bytes() {
        let cap = Offset::new(0x140);
        let original = 0xfedc_ba98_7654_3210_u64;
        let handler = ConfigPage::new(cap, original, &SEED).expect("valid page");
        let replacement = handler.replacement().to_le_bytes();
        let dsn = usize::from(cap.get() + SERIAL_OFFSET);

        let mut ecam = [0_u8; 4096];
        for (i, byte) in ecam.iter_mut().enumerate() {
            #[expect(
                clippy::cast_possible_truncation,
                reason = "synthetic test pattern wraps mod 256 intentionally"
            )]
            {
                *byte = (i.wrapping_mul(37).wrapping_add(11)) as u8;
            }
        }
        ecam[dsn..dsn + 8].copy_from_slice(&original.to_le_bytes());

        let mut expected_ecam = ecam;
        expected_ecam[dsn..dsn + 8].copy_from_slice(&replacement);

        // Capability header immediately before the DSN stays untouched.
        let header = handler.read_register(u64::from(cap.get()), Width::Long, || {
            Some(hw_from(&ecam, u64::from(cap.get()), Width::Long))
        });
        assert_eq!(
            header.bytes(),
            &ecam[usize::from(cap.get())..usize::from(cap.get()) + 4]
        );

        // Test every aligned and unaligned scalar read around the DSN window.
        let window_start = usize::from(cap.get()) - 8;
        let window_end = dsn + 16;
        for width in [Width::Byte, Width::Word, Width::Long, Width::Quad] {
            for offset in window_start..window_end {
                if offset + width.bytes() > usize::try_from(PAGE_BYTES).expect("page fits") {
                    continue;
                }
                let got = handler.read_register(offset as u64, width, || {
                    Some(hw_from(&ecam, offset as u64, width))
                });
                assert_eq!(
                    got.bytes(),
                    &expected_ecam[offset..offset + width.bytes()],
                    "mismatch at offset {offset:#x}, width {width:?}"
                );
            }
        }
    }
}
