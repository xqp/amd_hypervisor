//! The identify responses this driver answers for, and where in them the
//! identifying fields are.
//!
//! An identify response is four kilobytes the controller writes into a buffer
//! the guest chose, named by the physical region pointers the command
//! carried. Each identifying field is read out, replaced with what `spoof`
//! makes of it under the machine's seed, and written back, leaving every
//! other byte of the response as the hardware wrote it:
//!
//! - Identify Controller (`CNS = 0x01`, `NVMe` 2.0 §5.17.2.1): serial number
//!   (`SN`, offset 4, 20 bytes), FRU GUID (`FGUID`, offset 112, 16 bytes), and
//!   subsystem NQN (`SUBNQN`, offset 768, 256 bytes).
//! - Identify Namespace (`CNS = 0x00` / `0x11`, §5.17.2.2): `NGUID` (offset
//!   104, 16 bytes) and `EUI64` (offset 120, 8 bytes).
//! - Identify Namespace Identification Descriptor List (`CNS = 0x03`,
//!   §5.17.2.4): `EUI64` (`NIDT = 1`), `NGUID` (`NIDT = 2`), and `UUID` (`NIDT
//!   = 3`), transformed with the exact same functions so `CNS = 0x00` and `CNS
//!   = 0x03` agree byte for byte.

use core::{
    fmt::{self, Write as _},
    ops::Range,
};

use iommu::Translator;
use log::{info, warn};
use memory::{MemoryError, Physical, Written};
use spoof::Seed;
use x86_64::PhysAddr;

use crate::regs::PAGE;

/// Where the controller's serial number is in its identify response, and how
/// long it is.
const SERIAL: u64 = 4;
const SERIAL_BYTES: usize = 20;

/// Where the controller's FRU globally unique identifier is, and how long it
/// is.
const FGUID: u64 = 112;
const FGUID_BYTES: usize = 16;

/// Where the controller's NVM subsystem NQN is, and how long it is.
const SUBNQN: u64 = 768;
const SUBNQN_BYTES: usize = 256;

/// Where a namespace's NGUID is in its identify response, and how long it is.
const NGUID: u64 = 104;
const NGUID_BYTES: usize = 16;

/// Where a namespace's EUI64 is, and how long it is.
const EUI64: u64 = 120;
const EUI64_BYTES: usize = 8;

/// How many bytes a namespace UUID descriptor carries.
const UUID_BYTES: usize = 16;

/// How many bytes a canonical hyphenated RFC 4122 UUID string takes.
const UUID_TEXT_BYTES: usize = 36;

/// Size of each descriptor header in a `CNS = 0x03` descriptor list.
const DESCRIPTOR_HEADER: usize = 4;

/// `NIDT` values defined by `NVMe` 2.0 §5.17.2.4.
const NIDT_END: u8 = 0x00;
const NIDT_EUI64: u8 = 0x01;
const NIDT_NGUID: u8 = 0x02;
const NIDT_UUID: u8 = 0x03;

/// Descriptor payload lengths as `u64` for header matching.
const EUI64_LEN: u64 = EUI64_BYTES as u64;
const NGUID_LEN: u64 = NGUID_BYTES as u64;
const UUID_LEN: u64 = UUID_BYTES as u64;

/// An identify response's data buffer, in the guest's physical memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Response {
    /// Where the buffer begins. The guest chose it; it is page aligned or it
    /// is not, and if it is not the buffer runs to the end of that page and
    /// continues at the second pointer.
    prp1: PhysAddr,
    /// Where the buffer continues, once past the end of the first page.
    prp2: PhysAddr,
}

impl Response {
    /// A response buffer at the physical region pointers a command carried.
    #[must_use]
    pub(crate) const fn new(prp1: PhysAddr, prp2: PhysAddr) -> Self {
        Self { prp1, prp2 }
    }

    /// Replaces the controller's identifying fields — serial number, FRU GUID,
    /// and subsystem NQN — with others of the same shape.
    ///
    /// A failure is warned about and that is all: the response reaches the
    /// guest as the hardware wrote it, which is the state of affairs this
    /// driver exists to end, so the guest still runs and the boot still
    /// finishes. Originals are never logged.
    pub(crate) fn controller(&self, physical: &Physical, translator: Translator) {
        let seed = config::serial_seed();
        let serial_pair = match self.field::<SERIAL_BYTES>(physical, translator, SERIAL) {
            Ok(serial) => {
                let replaced = spoof::text(&serial, &seed);
                info!(
                    "nvme: the serial number is replaced with {:?}",
                    Shown(&replaced)
                );
                self.replaced(physical, translator, SERIAL, &replaced, "serial number");
                Some((serial, replaced))
            }
            Err(error) => {
                warn!(
                    "nvme: the serial number could not be read at {:#x}: {error}",
                    self.prp1.as_u64() + SERIAL
                );
                None
            }
        };
        match self.field::<FGUID_BYTES>(physical, translator, FGUID) {
            Ok(fguid) => {
                let replaced = spoof::bytes(&fguid, &seed);
                if replaced != fguid {
                    info!("nvme: the FGUID is replaced with {replaced:02x?}");
                    self.replaced(physical, translator, FGUID, &replaced, "FGUID");
                }
            }
            Err(error) => {
                warn!(
                    "nvme: the FGUID could not be read at {:#x}: {error}",
                    self.prp1.as_u64() + FGUID
                );
            }
        }
        match self.field::<SUBNQN_BYTES>(physical, translator, SUBNQN) {
            Ok(subnqn) => {
                let serial_refs = serial_pair.as_ref().map(|(orig, repl)| (orig, repl));
                let replaced = spoof_subnqn(&subnqn, serial_refs, &seed);
                if replaced != subnqn {
                    info!(
                        "nvme: the subsystem NQN is replaced with {:?}",
                        Shown(nul_trimmed(&replaced))
                    );
                    self.replaced(physical, translator, SUBNQN, &replaced, "subsystem NQN");
                }
            }
            Err(error) => {
                warn!(
                    "nvme: the subsystem NQN could not be read at {:#x}: {error}",
                    self.prp1.as_u64() + SUBNQN
                );
            }
        }
    }

    /// Replaces a namespace's two identifiers with others of the same shape.
    ///
    /// A field of zeroes means the namespace has no such identifier, and
    /// [`spoof::bytes`] leaves it exactly as it was: an absent identifier
    /// must not gain a value.
    pub(crate) fn namespace(&self, physical: &Physical, translator: Translator) {
        let nguid = match self.field::<NGUID_BYTES>(physical, translator, NGUID) {
            Ok(nguid) => nguid,
            Err(error) => {
                warn!(
                    "nvme: the NGUID could not be read at {:#x}: {error}",
                    self.prp1.as_u64() + NGUID
                );
                return;
            }
        };
        let eui64 = match self.field::<EUI64_BYTES>(physical, translator, EUI64) {
            Ok(eui64) => eui64,
            Err(error) => {
                warn!(
                    "nvme: the EUI64 could not be read at {:#x}: {error}",
                    self.prp1.as_u64() + EUI64
                );
                return;
            }
        };
        let seed = config::serial_seed();
        let nguid_replaced = spoof::bytes(&nguid, &seed);
        if nguid_replaced != nguid {
            info!("nvme: the NGUID is replaced with {nguid_replaced:02x?}");
        }
        self.replaced(physical, translator, NGUID, &nguid_replaced, "NGUID");
        let eui64_replaced = spoof::bytes(&eui64, &seed);
        if eui64_replaced != eui64 {
            info!("nvme: the EUI64 is replaced with {eui64_replaced:02x?}");
        }
        self.replaced(physical, translator, EUI64, &eui64_replaced, "EUI64");
    }

    /// Reads the active LBA format's `LBADS` (log2 of logical block size in
    /// bytes, e.g. `9` for 512 B or `12` for 4096 B) from an Identify
    /// Namespace response.
    #[must_use]
    pub(crate) fn namespace_lba_shift(
        &self,
        physical: &Physical,
        translator: Translator,
    ) -> Option<u8> {
        let flbas = self.field::<1>(physical, translator, 26).ok()?[0];
        let fmt_idx = u64::from(flbas & 0x0f);
        let lbaf = self
            .field::<4>(physical, translator, 128 + fmt_idx * 4)
            .ok()?;
        let shift = lbaf[2];
        (9..=12).contains(&shift).then_some(shift)
    }

    /// Walks a `CNS = 0x03` namespace identification descriptor list and
    /// replaces every EUI-64, NGUID, and UUID descriptor in place.
    pub(crate) fn namespace_descriptors(&self, physical: &Physical, translator: Translator) {
        let seed = config::serial_seed();
        let mut offset = 0_u64;
        while offset + DESCRIPTOR_HEADER as u64 <= PAGE {
            let header = match self.field::<DESCRIPTOR_HEADER>(physical, translator, offset) {
                Ok(header) => header,
                Err(error) => {
                    warn!(
                        "nvme: a namespace descriptor header could not be read at {:#x}: {error}",
                        self.prp1.as_u64() + offset
                    );
                    return;
                }
            };
            let kind = header[0];
            let length = u64::from(header[1]);
            if kind == NIDT_END || length == 0 {
                break;
            }
            let data_at = offset + DESCRIPTOR_HEADER as u64;
            let Some(next) = data_at.checked_add(length).filter(|&end| end <= PAGE) else {
                break;
            };
            match (kind, length) {
                (NIDT_EUI64, EUI64_LEN) => {
                    self.patch_descriptor::<EUI64_BYTES>(
                        physical, translator, data_at, kind, &seed,
                    );
                }
                (NIDT_NGUID, NGUID_LEN) => {
                    self.patch_descriptor::<NGUID_BYTES>(
                        physical, translator, data_at, kind, &seed,
                    );
                }
                (NIDT_UUID, UUID_LEN) => {
                    self.patch_descriptor::<UUID_BYTES>(physical, translator, data_at, kind, &seed);
                }
                _ => {}
            }
            offset = next;
        }
    }

    /// Reads, spoofs, and writes back one descriptor payload of fixed length.
    fn patch_descriptor<const BYTES: usize>(
        &self,
        physical: &Physical,
        translator: Translator,
        at: u64,
        nidt: u8,
        seed: &Seed,
    ) {
        let mut payload = match self.field::<BYTES>(physical, translator, at) {
            Ok(payload) => payload,
            Err(error) => {
                warn!(
                    "nvme: a namespace descriptor (nidt {nidt}) could not be read at {:#x}: \
                     {error}",
                    self.prp1.as_u64() + at
                );
                return;
            }
        };
        if let Some(named) = spoof_descriptor(nidt, &mut payload, seed) {
            info!("nvme: the {named} is replaced with {payload:02x?}");
            self.replaced(physical, translator, at, &payload, named);
        }
    }

    /// Writes one field's replacement back, warning about every way it could
    /// not have landed.
    fn replaced<const BYTES: usize>(
        &self,
        physical: &Physical,
        translator: Translator,
        at: u64,
        with: &[u8; BYTES],
        named: &str,
    ) {
        match self.replace(physical, translator, at, with) {
            Ok(Written::Committed) => {}
            Ok(Written::Discarded) => warn!(
                "nvme: the guest's memory refused the {named}'s replacement at {:#x}",
                self.prp1.as_u64() + at
            ),
            Err(error) => warn!(
                "nvme: the {named} could not be replaced at {:#x}: {error}",
                self.prp1.as_u64() + at
            ),
        }
    }

    /// Reads the field `BYTES` long at `at` out of the response.
    ///
    /// # Errors
    ///
    /// Whatever reaching the guest's memory reports, or
    /// [`MemoryError::Range`] if the command's pointers do not describe a
    /// range inside the physical address space.
    fn field<const BYTES: usize>(
        &self,
        physical: &Physical,
        translator: Translator,
        at: u64,
    ) -> Result<[u8; BYTES], MemoryError> {
        let mut field = [0; BYTES];
        let mut filled = 0;
        for (where_, bytes) in pieces(self.prp1, self.prp2, at, BYTES as u64) {
            if bytes == 0 {
                continue;
            }
            let where_ = translator
                .translate(physical, where_)
                .ok_or(MemoryError::Range { gpa: where_, bytes })?;
            let bytes = as_usize(bytes);
            physical.read(where_, &mut field[filled..][..bytes])?;
            filled += bytes;
        }
        Ok(field)
    }

    /// Writes a field back where it was read from.
    ///
    /// # Errors
    ///
    /// Whatever reaching the guest's memory reports. A range the guest's
    /// memory declines is not an error — [`Written::Discarded`] says so, and
    /// the field is left as the hardware wrote it.
    fn replace<const BYTES: usize>(
        &self,
        physical: &Physical,
        translator: Translator,
        at: u64,
        with: &[u8; BYTES],
    ) -> Result<Written, MemoryError> {
        let mut written = 0;
        let mut reached = Written::Committed;
        for (where_, bytes) in pieces(self.prp1, self.prp2, at, BYTES as u64) {
            if bytes == 0 {
                continue;
            }
            let where_ = translator
                .translate(physical, where_)
                .ok_or(MemoryError::Range { gpa: where_, bytes })?;
            let bytes = as_usize(bytes);
            if physical.write(where_, &with[written..][..bytes])? == Written::Discarded {
                reached = Written::Discarded;
            }
            written += bytes;
        }
        Ok(reached)
    }
}

/// Replaces one `CNS = 0x03` descriptor payload in place when its type and
/// length name a hardware identifier.
///
/// Returns the descriptor's label when the payload changed, or `None` when
/// the descriptor carries no identity or stayed identical.
fn spoof_descriptor(nidt: u8, payload: &mut [u8], seed: &Seed) -> Option<&'static str> {
    match (nidt, payload.len()) {
        (NIDT_EUI64, EUI64_BYTES) => {
            let original: [u8; EUI64_BYTES] = payload.try_into().ok()?;
            let replaced = spoof::bytes(&original, seed);
            if replaced == original {
                return None;
            }
            payload.copy_from_slice(&replaced);
            Some("descriptor EUI64")
        }
        (NIDT_NGUID, NGUID_BYTES) => {
            let original: [u8; NGUID_BYTES] = payload.try_into().ok()?;
            let replaced = spoof::bytes(&original, seed);
            if replaced == original {
                return None;
            }
            payload.copy_from_slice(&replaced);
            Some("descriptor NGUID")
        }
        (NIDT_UUID, UUID_BYTES) => {
            let original: [u8; UUID_BYTES] = payload.try_into().ok()?;
            let replaced = spoof::uuid(&original, seed);
            if replaced == original {
                return None;
            }
            payload.copy_from_slice(&replaced);
            Some("descriptor UUID")
        }
        _ => None,
    }
}

/// Replaces the identifying part of an `NVMe` subsystem NQN while preserving
/// its `nqn.YYYY-MM.<domain>:` structure and NUL termination.
///
/// When the controller's original serial number appears in the subsystem NQN,
/// every occurrence past the first colon is replaced with the spoofed serial
/// number so both fields stay consistent. Otherwise, the segment after the
/// last colon is replaced as a canonical UUID if it parses as one, or via
/// [`spoof::text`] preserving length and character classes.
fn spoof_subnqn(
    original: &[u8; SUBNQN_BYTES],
    serial: Option<(&[u8; SERIAL_BYTES], &[u8; SERIAL_BYTES])>,
    seed: &Seed,
) -> [u8; SUBNQN_BYTES] {
    let len = original
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(original.len());
    if len == 0 {
        return *original;
    }
    let mut replaced = *original;
    let Some(first_colon) = original[..len].iter().position(|&byte| byte == b':') else {
        return spoof::text(original, seed);
    };
    if let Some((orig_sn, spoof_sn)) = serial
        && let Some(range) = trimmed_range(orig_sn)
        && range.len() >= 4
    {
        let needle = &orig_sn[range.clone()];
        let replacement = &spoof_sn[range];
        let mut cursor = first_colon + 1;
        let mut matched = false;
        while cursor + needle.len() <= len {
            if &replaced[cursor..cursor + needle.len()] == needle {
                replaced[cursor..cursor + needle.len()].copy_from_slice(replacement);
                cursor += needle.len();
                matched = true;
            } else {
                cursor += 1;
            }
        }
        if matched {
            return replaced;
        }
    }
    let last_colon = original[..len]
        .iter()
        .rposition(|&byte| byte == b':')
        .unwrap_or(first_colon);
    let suffix_start = if last_colon + 1 < len {
        last_colon + 1
    } else if first_colon + 1 < len {
        first_colon + 1
    } else {
        return replaced;
    };
    let suffix = &original[suffix_start..len];
    if let Some((raw, uppercase)) = parse_uuid(suffix) {
        let spoofed = spoof::uuid(&raw, seed);
        format_uuid(&spoofed, uppercase, &mut replaced[suffix_start..len]);
        return replaced;
    }
    let mut scratch = [0_u8; SUBNQN_BYTES];
    scratch[..suffix.len()].copy_from_slice(suffix);
    let spoofed = spoof::text(&scratch, seed);
    replaced[suffix_start..len].copy_from_slice(&spoofed[..suffix.len()]);
    replaced
}

/// The byte range of `field` without leading or trailing ASCII spaces or NULs.
fn trimmed_range(field: &[u8]) -> Option<Range<usize>> {
    let start = field.iter().position(|&byte| byte != b' ' && byte != 0)?;
    let end = field
        .iter()
        .rposition(|&byte| byte != b' ' && byte != 0)
        .map_or(start, |last| last + 1);
    Some(start..end)
}

/// The prefix of `field` up to the first NUL byte.
fn nul_trimmed(field: &[u8]) -> &[u8] {
    let len = field
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(field.len());
    &field[..len]
}

/// Parses a canonical hyphenated RFC 4122 UUID (`8-4-4-4-12` hex digits),
/// returning its sixteen bytes and whether uppercase hex letters were used.
fn parse_uuid(text: &[u8]) -> Option<([u8; UUID_BYTES], bool)> {
    if text.len() != UUID_TEXT_BYTES
        || text[8] != b'-'
        || text[13] != b'-'
        || text[18] != b'-'
        || text[23] != b'-'
    {
        return None;
    }
    let mut out = [0_u8; UUID_BYTES];
    let mut uppercase = false;
    let mut pos = 0;
    for byte in &mut out {
        if matches!(pos, 8 | 13 | 18 | 23) {
            pos += 1;
        }
        let high = hex_nibble(text[pos])?;
        let low = hex_nibble(text[pos + 1])?;
        uppercase |= text[pos].is_ascii_uppercase() || text[pos + 1].is_ascii_uppercase();
        *byte = (high << 4) | low;
        pos += 2;
    }
    Some((out, uppercase))
}

/// Formats `uuid` into a 36-byte canonical hyphenated UUID buffer.
fn format_uuid(uuid: &[u8; UUID_BYTES], uppercase: bool, out: &mut [u8]) {
    const LOWER: &[u8; 16] = b"0123456789abcdef";
    const UPPER: &[u8; 16] = b"0123456789ABCDEF";
    let digits = if uppercase { UPPER } else { LOWER };
    let mut pos = 0;
    for &byte in uuid {
        if matches!(pos, 8 | 13 | 18 | 23) {
            out[pos] = b'-';
            pos += 1;
        }
        out[pos] = digits[usize::from(byte >> 4)];
        out[pos + 1] = digits[usize::from(byte & 0x0f)];
        pos += 2;
    }
}

/// Converts one ASCII hex digit to its nibble value.
const fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Formats an ASCII field for logging with unprintable bytes rendered as
/// dots, allocating nothing on the heap.
struct Shown<'a>(&'a [u8]);

impl fmt::Debug for Shown<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_char('"')?;
        for &byte in self.0 {
            let display = if byte.is_ascii_graphic() || byte == b' ' {
                byte as char
            } else {
                '.'
            };
            formatter.write_char(display)?;
        }
        formatter.write_char('"')
    }
}

/// A field's length as `usize`.
///
/// Every length here is one identify field's, at most 256 bytes, so the cast
/// loses nothing on any target a field could fit in memory on.
#[expect(
    clippy::cast_possible_truncation,
    reason = "a field's length is at most 256 bytes, which a usize holds on any target this crate runs on"
)]
const fn as_usize(bytes: u64) -> usize {
    bytes as usize
}

/// Where a range of the response's data buffer is, in one or two pieces.
///
/// The buffer starts at `prp1` and, once past the end of that page, continues
/// at `prp2` (masked to its page boundary per `NVMe` 2.0 §4.3.2) — which is
/// how a physical region pair describes a 4 KiB buffer that is not page
/// aligned. A range within the 4 KiB response (`at + bytes <= PAGE`) lands in
/// one of three shapes: inside the first page, straddling the end of it, or
/// wholly inside the second page. An empty piece's address is meaningless.
#[must_use]
fn pieces(prp1: PhysAddr, prp2: PhysAddr, at: u64, bytes: u64) -> [(u64, u64); 2] {
    let start = prp1.as_u64() + at;
    let page = (prp1.as_u64() & !(PAGE - 1)) + PAGE;
    let second = prp2.as_u64() & !(PAGE - 1);
    if start >= page {
        // Entirely past the first page: at `prp2`, as far in as the range is
        // past the end. The subtraction is in range because the branch says
        // so.
        [(second + (start - page), bytes), (0, 0)]
    } else if start + bytes <= page {
        [(start, bytes), (0, 0)]
    } else {
        // Straddling: to the end of the first page, then the rest from the
        // start of the second. Both subtractions are in range, because the
        // two branches above say so.
        let first = page - start;
        [(start, first), (second, bytes - first)]
    }
}

#[cfg(test)]
mod tests {
    use spoof::Seed;
    use x86_64::PhysAddr;

    use super::{
        NIDT_EUI64, NIDT_NGUID, NIDT_UUID, SUBNQN, SUBNQN_BYTES, nul_trimmed, pieces,
        spoof_descriptor, spoof_subnqn,
    };

    /// A test seed fixed for all identify unit tests.
    const SEED: Seed = Seed::new([0x5e; 16]);

    /// A page-aligned first pointer, whose buffer needs no second.
    const ALIGNED: PhysAddr = PhysAddr::new(0x5000);

    /// A first pointer mid-page, whose buffer runs to the page's end and
    /// continues elsewhere.
    const SPLIT: PhysAddr = PhysAddr::new(0x5830);

    /// Where a split buffer continues.
    const SECOND: PhysAddr = PhysAddr::new(0x9000);

    fn nqn(text: &[u8]) -> [u8; SUBNQN_BYTES] {
        let mut buf = [0_u8; SUBNQN_BYTES];
        buf[..text.len()].copy_from_slice(text);
        buf
    }

    #[test]
    fn a_range_inside_the_first_page_is_one_piece() {
        assert_eq!(pieces(ALIGNED, SECOND, 4, 20), [(0x5004, 20), (0, 0)]);
        assert_eq!(pieces(SPLIT, SECOND, 8, 8), [(0x5838, 8), (0, 0)]);
    }

    #[test]
    fn a_range_reaching_the_pages_end_is_still_one_piece() {
        // Eight bytes at 0xff8 of the page: the last eight it holds.
        assert_eq!(pieces(ALIGNED, SECOND, 0xff8, 8), [(0x5ff8, 8), (0, 0)]);
    }

    #[test]
    fn a_range_past_the_pages_end_is_two() {
        assert_eq!(pieces(SPLIT, SECOND, 0x7d0, 20), [(0x9000, 20), (0, 0)]);
        assert_eq!(
            pieces(SPLIT, SECOND, 0x7c0, 32),
            [(0x5ff0, 16), (0x9000, 16)]
        );
    }

    #[test]
    fn a_range_wholly_past_the_first_page_is_at_the_second() {
        // A buffer beginning sixteen bytes before its page's end: the NGUID
        // of a namespace, a hundred and four bytes into the response, is
        // entirely past that end and into the second page.
        let near = PhysAddr::new(0x5ff0);
        assert_eq!(pieces(near, SECOND, 104, 16), [(0x9058, 16), (0, 0)]);
        // The EUI64, eight bytes further on, likewise.
        assert_eq!(pieces(near, SECOND, 120, 8), [(0x9068, 8), (0, 0)]);
        // And a field straddling the first page's end still splits.
        assert_eq!(pieces(near, SECOND, 4, 20), [(0x5ff4, 12), (0x9000, 8)]);
    }

    #[test]
    fn subnqn_straddling_pages_splits_and_masks_prp2() {
        let near = PhysAddr::new(0x5c80);
        let dirty_second = PhysAddr::new(0x9045);
        assert_eq!(
            pieces(near, dirty_second, SUBNQN, SUBNQN_BYTES as u64),
            [(0x5f80, 128), (0x9000, 128)]
        );
    }

    #[test]
    fn descriptors_match_identify_namespace_byte_for_byte() {
        let mut eui64 = [0x00, 0x25, 0x38, 0x51, 0x21, 0x50, 0x12, 0x34];
        let expected_eui64 = spoof::bytes(&eui64, &SEED);
        assert_eq!(
            spoof_descriptor(NIDT_EUI64, &mut eui64, &SEED),
            Some("descriptor EUI64")
        );
        assert_eq!(eui64, expected_eui64);

        let mut nguid = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
        let expected_nguid = spoof::bytes(&nguid, &SEED);
        assert_eq!(
            spoof_descriptor(NIDT_NGUID, &mut nguid, &SEED),
            Some("descriptor NGUID")
        );
        assert_eq!(nguid, expected_nguid);

        let mut uuid = [
            0x4c, 0x4c, 0x45, 0x44, 0, 0x4f, 0x11, 0xd9, 0x8e, 0x41, 0, 0xc0, 0x4f, 0xd4, 0xb0,
            0x68,
        ];
        let expected_uuid = spoof::uuid(&uuid, &SEED);
        assert_eq!(
            spoof_descriptor(NIDT_UUID, &mut uuid, &SEED),
            Some("descriptor UUID")
        );
        assert_eq!(uuid, expected_uuid);

        // Command Set Identifier (NIDT = 0x04) is left untouched.
        let mut csi = [0x00];
        assert_eq!(spoof_descriptor(0x04, &mut csi, &SEED), None);
        assert_eq!(csi, [0x00]);
    }

    #[test]
    fn subnqn_with_embedded_serial_matches_spoofed_serial() {
        let serial = *b"S64GNE0R123456      ";
        let spoofed_sn = spoof::text(&serial, &SEED);
        let original = nqn(b"nqn.1994-11.com.samsung:nvme:PM9A1:M.2:S64GNE0R123456");
        let replaced = spoof_subnqn(&original, Some((&serial, &spoofed_sn)), &SEED);
        let prefix = b"nqn.1994-11.com.samsung:nvme:PM9A1:M.2:";
        let text = nul_trimmed(&replaced);
        assert!(text.starts_with(prefix));
        assert_eq!(&text[prefix.len()..], &spoofed_sn[..14]);
        assert_ne!(replaced, original);
    }

    #[test]
    fn subnqn_with_uuid_stays_a_valid_v4_uuid() {
        let original = nqn(b"nqn.2014-08.org.nvmexpress:uuid:4c4c4544-004f-11d9-8e41-00c04fd4b068");
        let replaced = spoof_subnqn(&original, None, &SEED);
        let prefix = b"nqn.2014-08.org.nvmexpress:uuid:";
        let text = nul_trimmed(&replaced);
        assert!(text.starts_with(prefix));
        assert_ne!(replaced, original);
        let uuid_str = &text[prefix.len()..];
        assert_eq!(uuid_str.len(), 36);
        assert_eq!(uuid_str[14], b'4');
        assert!(matches!(uuid_str[19], b'8' | b'9' | b'a' | b'b'));
    }

    #[test]
    fn subnqn_vendor_suffix_keeps_domain_prefix() {
        let original = nqn(b"nqn.2019-08.org.qemu:deadbeef1234");
        let replaced = spoof_subnqn(&original, None, &SEED);
        let prefix = b"nqn.2019-08.org.qemu:";
        let text = nul_trimmed(&replaced);
        assert!(text.starts_with(prefix));
        assert_ne!(text, nul_trimmed(&original));
    }

    #[test]
    fn empty_subnqn_stays_empty() {
        let empty = [0_u8; SUBNQN_BYTES];
        assert_eq!(spoof_subnqn(&empty, None, &SEED), empty);
    }
}
