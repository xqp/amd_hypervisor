//! PCI identity interposition over ECAM.
//!
//! A PCI function's 4 KiB ECAM configuration page is reached through
//! memory-mapped I/O, so trapping it in L0 nested page tables answers every
//! read of the identity fields on it consistently from [`config::serial_seed`]
//! for firmware, L1, and any nested L2 guest alike — composed L2 nested tables
//! inherit L0's interposed regions automatically. Two fields are overlaid:
//!
//! - the eight-byte **Device Serial Number** in Extended Capability `0x0003`,
//!   at `[cap + 4 .. cap + 12)` in extended configuration space; and
//! - with the `subsystem` feature, the four-byte **subsystem identity** at
//!   config offset `0x2C` (Subsystem Vendor + Device ID), the same value the
//!   legacy-port overlay in the exits crate answers so the two paths agree and
//!   a reader going through ECAM cannot catch a discrepancy.
//!
//! # Cost model
//!
//! Only functions that actually carry a field to overlay have their single
//! 4 KiB ECAM page trapped; every other function and every BAR (data path,
//! interrupts, DMA) stays untouched. Configuration reads are bursty at `PnP`
//! enumeration and rare afterwards, so this is not a hot path. On a trapped
//! page:
//!
//! - Reads and writes outside every overlaid field pass straight through to the
//!   underlying hardware mapping (`Hardware::Reached` / `Commit::Hardware`).
//! - Reads wholly inside one field answer directly out of the cached
//!   replacement without touching the uncached ECAM mapping.
//! - Reads straddling a field boundary read hardware once and overlay only the
//!   bytes that fall inside a field.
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

/// One overlaid field inside a 4 KiB ECAM page: a short run of little-endian
/// replacement bytes at a fixed offset.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Field {
    /// Byte offset of the field inside the 4 KiB page.
    offset: u16,
    /// Length of the field in bytes, `1..=8`.
    len: u8,
    /// Little-endian replacement bytes; only the first `len` are meaningful.
    bytes: [u8; SERIAL_BYTES],
}

impl Field {
    /// First byte offset the field covers.
    const fn start(&self) -> u64 {
        self.offset as u64
    }

    /// One past the last byte offset the field covers.
    const fn end(&self) -> u64 {
        self.offset as u64 + self.len as u64
    }

    /// The replacement byte at absolute page `offset`, if the field covers it.
    fn byte(&self, offset: u64) -> Option<u8> {
        let within = usize::try_from(offset.checked_sub(self.start())?).ok()?;
        (within < self.len as usize).then(|| self.bytes[within])
    }
}

/// Builds the Device Serial Number field for a DSN capability at `capability`.
///
/// Returns `None` if `capability` is outside extended configuration space,
/// misaligned, overflows the 4 KiB ECAM page, or if `original` carries no real
/// serial number.
fn serial_field(capability: Offset, original: u64, seed: &Seed) -> Option<Field> {
    let cap = capability.get();
    if cap < EXTENDED_START || !cap.is_multiple_of(4) {
        return None;
    }
    let cap_end = cap.checked_add(CAPABILITY_BYTES)?;
    if u64::from(cap_end) > PAGE_BYTES {
        return None;
    }
    Some(Field {
        offset: cap + SERIAL_OFFSET,
        // The Device Serial Number register pair is exactly SERIAL_BYTES (8)
        // bytes, so the length is a literal rather than a narrowing cast.
        len: 8,
        bytes: spoofed(original, seed)?.to_le_bytes(),
    })
}

/// Builds the subsystem-identity field (config offset `0x2C`, four bytes) from
/// a 32-bit replacement.
#[cfg(feature = "subsystem")]
fn subsystem_field(replacement: u32) -> Field {
    let bytes = replacement.to_le_bytes();
    Field {
        offset: subsys::SUBSYSTEM_OFFSET,
        len: 4,
        bytes: [bytes[0], bytes[1], bytes[2], bytes[3], 0, 0, 0, 0],
    }
}

/// One PCI function's 4 KiB ECAM configuration page with its identity fields
/// overlaid: the Device Serial Number in extended space and/or the subsystem
/// identity at offset `0x2C`. A read of an overlaid field answers from the
/// cached replacement; every other byte passes through to hardware.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConfigPage {
    /// The subsystem-identity field, when this function has one overlaid.
    subsystem: Option<Field>,
    /// The Device Serial Number field, when this function has one overlaid.
    dsn: Option<Field>,
}

impl ConfigPage {
    /// Builds a serial-only config-page handler for a DSN capability starting
    /// at `capability`.
    ///
    /// Returns `None` under the same conditions as [`serial_field`].
    #[must_use]
    pub fn new(capability: Offset, original: u64, seed: &Seed) -> Option<Self> {
        Some(Self {
            subsystem: None,
            dsn: Some(serial_field(capability, original, seed)?),
        })
    }

    /// Byte offset inside the 4 KiB ECAM page where the 8-byte serial begins,
    /// or zero when no serial is overlaid.
    #[must_use]
    pub const fn dsn_offset(&self) -> u16 {
        match self.dsn {
            Some(field) => field.offset,
            None => 0,
        }
    }

    /// Replacement 64-bit Device Serial Number shown to the guest, or zero when
    /// no serial is overlaid.
    #[must_use]
    pub const fn replacement(&self) -> u64 {
        match self.dsn {
            Some(field) => u64::from_le_bytes(field.bytes),
            None => 0,
        }
    }

    /// The fields this page overlays, in ascending offset order. Fields never
    /// overlap, so at most one contains any given access.
    fn fields(&self) -> impl Iterator<Item = &Field> {
        self.subsystem.iter().chain(self.dsn.iter())
    }

    /// Answers one scalar read of `width` bytes at `offset` within the ECAM
    /// page.
    ///
    /// `hardware` is invoked only when the access reads at least one byte
    /// outside every overlaid field; a read contained completely inside one
    /// field avoids touching the uncached ECAM mapping altogether.
    #[must_use]
    pub fn read_register(
        &self,
        offset: u64,
        width: Width,
        hardware: impl FnOnce() -> Option<Data>,
    ) -> Data {
        let len = width.bytes() as u64;
        let end = offset.saturating_add(len);

        // Fast path: a read wholly inside one field answers from the cached
        // replacement and never touches hardware.
        for field in self.fields() {
            if offset >= field.start() && end <= field.end() {
                let start = usize::try_from(offset - field.start()).unwrap_or(0);
                let mut value = 0_u64;
                for pos in 0..width.bytes() {
                    value |= u64::from(field.bytes[start + pos]) << (pos * 8);
                }
                return Data::from_u64(value, width);
            }
        }

        // No field in range: pass straight through to hardware.
        if !self
            .fields()
            .any(|field| offset < field.end() && end > field.start())
        {
            return hardware().unwrap_or_else(|| Data::from_u64(0, width));
        }

        // Straddling read: keep hardware bytes outside every field and overlay
        // the replacement bytes inside.
        let mut bytes = [0_u8; 16];
        if let Some(real) = hardware() {
            let real = real.bytes();
            bytes[..real.len()].copy_from_slice(real);
        }
        for (pos, slot) in bytes.iter_mut().enumerate().take(width.bytes()) {
            let absolute = offset + pos as u64;
            for field in self.fields() {
                if let Some(byte) = field.byte(absolute) {
                    *slot = byte;
                }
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
        // Every overlaid identity field is architecturally read-only, while
        // every writable register on the page (command, status, MSI-X, PMCSR,
        // AER) belongs to hardware.
        Commit::Hardware
    }
}

/// What one function's ECAM interposition answers, carried to the bring-up log.
pub struct Answer {
    /// Guest-physical base of the trapped 4 KiB ECAM page.
    gpa: u64,
    /// `(original, replacement)` Device Serial Number, when one is overlaid.
    serial: Option<(u64, u64)>,
    /// `(original, replacement)` subsystem identity, when one is overlaid.
    subsystem: Option<(u32, u32)>,
}

/// Builds the ECAM interposition region for `function` if it needs any identity
/// field overlaid, returning the region alongside what it answers.
///
/// A single 4 KiB page carries both fields, so a function that has a DSN *and*
/// a spoofed subsystem identity is trapped once, not twice.
#[must_use]
pub fn region(function: &Function, seed: &Seed) -> Option<(Region, Answer)> {
    let gpa = function.phys()?;
    if !gpa.as_u64().is_multiple_of(PAGE_BYTES) {
        return None;
    }

    let serial = function
        .capabilities()
        .serial_number()
        .and_then(|capability| Some((capability, function.serial()?)))
        .and_then(|(capability, original)| {
            Some((serial_field(capability, original, seed)?, original))
        });

    #[cfg(feature = "subsystem")]
    let subsystem = subsys::subsystem(function, seed);
    #[cfg(not(feature = "subsystem"))]
    let subsystem: Option<(u32, u32)> = None;

    let subsystem_overlay = {
        #[cfg(feature = "subsystem")]
        {
            subsystem.map(|(_, replacement)| subsystem_field(replacement))
        }
        #[cfg(not(feature = "subsystem"))]
        {
            None
        }
    };

    if serial.is_none() && subsystem_overlay.is_none() {
        return None;
    }

    let page = ConfigPage {
        subsystem: subsystem_overlay,
        dsn: serial.map(|(field, _)| field),
    };
    let answer = Answer {
        gpa: gpa.as_u64(),
        serial: serial.map(|(field, original)| (original, u64::from_le_bytes(field.bytes))),
        subsystem,
    };
    let region = Region {
        gpa,
        bytes: PAGE_BYTES,
        trap: Some(Trap::Everything),
        device: Box::new(page),
    };
    Some((region, answer))
}

/// Interposes the ECAM page of every PCI function that carries an identity
/// field to overlay, returning the nested-table change to discharge.
///
/// Called once during bring-up before the first guest entry so firmware, L1,
/// and every composed L2 guest observe only the spoofed identities. Fails open
/// per function if any registration is refused.
pub fn interpose(space: &mut AddressSpace, partition: &Partition, pci: &Pci) -> Change {
    let seed = config::serial_seed();
    let mut owed = Change::None;
    let mut taken = 0_u32;

    for function in pci.topology().functions() {
        let Some((region, answer)) = region(function, &seed) else {
            continue;
        };
        let gpa = region.gpa;
        match partition.interpose(space, [region]) {
            Ok(change) => {
                owed = owed.and(change);
                taken += 1;
                if let Some((original, replacement)) = answer.subsystem {
                    info!(
                        "ecam: {} ({:04x}:{:04x}) at {:#x} subsystem {original:#010x} answers {replacement:#010x}",
                        function.address(),
                        function.vendor(),
                        function.device(),
                        answer.gpa,
                    );
                }
                if let Some((original, replacement)) = answer.serial {
                    info!(
                        "ecam: {} ({:04x}:{:04x}) at {:#x} serial {original:#018x} answers {replacement:#018x}",
                        function.address(),
                        function.vendor(),
                        function.device(),
                        answer.gpa,
                    );
                }
            }
            Err(error) => {
                warn!(
                    "ecam: {} ECAM at {:#x} was left alone: {error}",
                    function.address(),
                    gpa.as_u64(),
                );
            }
        }
    }

    if taken == 0 {
        info!("ecam: no PCI identity fields to interpose");
    } else {
        info!("ecam: interposed {taken} PCI function ECAM page(s)");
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
