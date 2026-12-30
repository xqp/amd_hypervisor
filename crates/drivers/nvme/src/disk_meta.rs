//! Live on-disk metadata interposition for `NVMe` I/O reads: GPT Disk GUID
//! (with IEEE CRC-32 recalculation), non-zero MBR signatures, and NTFS / FAT32
//! / FAT16 volume serial numbers.
//!
//! Tracks a small bounded table of metadata LBA ranges per controller (LBA 0,
//! LBA 1, backup GPT header, GPT partition entries, and each discovered
//! partition's VBR and backup VBR). Ordinary data reads check only this table
//! and bypass all waiting and patching.

use spoof::Seed;

/// Maximum number of watched LBA ranges per `NVMe` controller.
const MAX_WATCHED: usize = 32;

/// Minimum valid GPT header size per UEFI 2.10.
const GPT_MIN_HEADER_SIZE: usize = 92;

/// Maximum GPT partition-entry sectors watched (128 entries * 128 B = 32
/// sectors at 512 B/sector; capped at 64 for larger tables).
const MAX_GPT_ENTRY_SECTORS: u32 = 64;

/// What kind of on-disk metadata occupies a watched LBA range.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LbaKind {
    /// LBA 0 (MBR or GPT Protective MBR).
    Mbr,
    /// Primary (LBA 1) or backup (`AlternateLBA`) GPT header.
    GptHeader,
    /// GPT partition entry array (read-only scan to discover partition VBRs).
    GptEntries,
    /// Partition Volume Boot Record (NTFS / FAT32 / FAT16) or its backup copy.
    Vbr {
        /// Starting LBA of the partition, used to locate the backup VBR; `None`
        /// when this entry is already the backup VBR.
        partition_start: Option<u64>,
    },
}

/// One watched contiguous range of LBAs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct WatchedRange {
    start: u64,
    count: u32,
    kind: LbaKind,
}

impl WatchedRange {
    const fn end(self) -> u64 {
        self.start.saturating_add(self.count as u64)
    }

    const fn contains(self, lba: u64) -> bool {
        lba >= self.start && lba < self.end()
    }

    const fn overlaps(self, slba: u64, nlb: u32) -> bool {
        let req_end = slba.saturating_add(nlb as u64);
        slba < self.end() && self.start < req_end
    }
}

/// What [`DiskMeta::process_sector`] did to a metadata sector.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SectorEvent {
    /// No modification needed (e.g. GPT entries scan or Protective MBR).
    Unchanged,
    /// Patched a non-zero MBR disk signature in LBA 0.
    MbrSpoofed { old: u32, new: u32 },
    /// Patched an NTFS 64-bit volume serial in a VBR or backup VBR.
    NtfsSpoofed { lba: u64, old: u64, new: u64 },
    /// Patched a FAT32 or FAT16/12 32-bit volume serial in a VBR or backup VBR.
    FatSpoofed { lba: u64, old: u32, new: u32 },
}

impl SectorEvent {
    /// Whether the sector buffer was modified and must be written back to
    /// guest memory.
    #[must_use]
    pub(crate) const fn modified(self) -> bool {
        !matches!(self, Self::Unchanged)
    }
}

/// Per-controller metadata LBA table and logical block size.
pub(crate) struct DiskMeta {
    /// Log2 of logical block size in bytes (`9` = 512 B, `12` = 4096 B).
    lba_shift: u8,
    ranges: [Option<WatchedRange>; MAX_WATCHED],
    count: usize,
}

impl DiskMeta {
    /// Creates an initial table watching LBA 0 (MBR) and LBA 1 (Primary GPT).
    #[must_use]
    pub(crate) const fn new() -> Self {
        let mut ranges = [None; MAX_WATCHED];
        ranges[0] = Some(WatchedRange {
            start: 0,
            count: 1,
            kind: LbaKind::Mbr,
        });
        ranges[1] = Some(WatchedRange {
            start: 1,
            count: 1,
            kind: LbaKind::GptHeader,
        });
        Self {
            lba_shift: 9,
            ranges,
            count: 2,
        }
    }

    /// Updates the logical block size shift (`9..=12`, i.e. 512 B .. 4096 B).
    pub(crate) fn set_lba_shift(&mut self, shift: u8) {
        if (9..=12).contains(&shift) {
            self.lba_shift = shift;
        }
    }

    /// Current logical block size in bytes (`512` .. `4096`).
    #[must_use]
    pub(crate) const fn block_bytes(&self) -> usize {
        1usize << self.lba_shift
    }

    /// Fast check: whether an NVM Read of `[slba, slba + nlb)` touches any
    /// watched metadata sector.
    #[must_use]
    pub(crate) fn overlaps(&self, slba: u64, nlb: u32) -> bool {
        if nlb == 0 {
            return false;
        }
        for slot in &self.ranges[..self.count] {
            if let Some(range) = slot
                && range.overlaps(slba, nlb)
            {
                return true;
            }
        }
        false
    }

    /// Returns the [`LbaKind`] for `lba`, if it is currently watched.
    #[must_use]
    pub(crate) fn kind_of(&self, lba: u64) -> Option<LbaKind> {
        for slot in &self.ranges[..self.count] {
            if let Some(range) = slot
                && range.contains(lba)
            {
                return Some(range.kind);
            }
        }
        None
    }

    /// Registers a new watched range if not already present and space remains.
    fn watch(&mut self, start: u64, count: u32, kind: LbaKind) {
        if count == 0 {
            return;
        }
        for slot in &self.ranges[..self.count] {
            if let Some(existing) = slot
                && existing.start == start
                && existing.kind == kind
            {
                return;
            }
        }
        if self.count < MAX_WATCHED {
            self.ranges[self.count] = Some(WatchedRange { start, count, kind });
            self.count += 1;
        }
    }

    /// Inspects and (where applicable) patches one logical block at `lba` in
    /// place using `seed`.
    pub(crate) fn process_sector(
        &mut self,
        lba: u64,
        sector: &mut [u8],
        seed: &Seed,
    ) -> SectorEvent {
        let Some(kind) = self.kind_of(lba) else {
            return SectorEvent::Unchanged;
        };
        match kind {
            LbaKind::Mbr => self.process_mbr(sector, seed),
            LbaKind::GptHeader => {
                self.scan_gpt_header(sector);
                SectorEvent::Unchanged
            }
            LbaKind::GptEntries => {
                self.scan_gpt_entries(sector);
                SectorEvent::Unchanged
            }
            LbaKind::Vbr { partition_start } => {
                self.process_vbr(lba, partition_start, sector, seed)
            }
        }
    }

    fn process_mbr(&mut self, sector: &mut [u8], seed: &Seed) -> SectorEvent {
        if sector.len() < 512 || sector[510] != 0x55 || sector[511] != 0xAA {
            return SectorEvent::Unchanged;
        }
        // Discover non-GPT MBR partition VBRs.
        for idx in 0..4usize {
            let base = 0x1BE + idx * 16;
            let ptype = sector[base + 4];
            if ptype != 0 && ptype != 0xEE {
                let start = u64::from(u32::from_le_bytes([
                    sector[base + 8],
                    sector[base + 9],
                    sector[base + 10],
                    sector[base + 11],
                ]));
                if start > 0 {
                    self.watch(
                        start,
                        1,
                        LbaKind::Vbr {
                            partition_start: Some(start),
                        },
                    );
                }
            }
        }
        let orig_bytes = [sector[0x1B8], sector[0x1B9], sector[0x1BA], sector[0x1BB]];
        let old = u32::from_le_bytes(orig_bytes);
        // Leave GPT Protective MBR's standard 0x00000000 signature untouched.
        if old == 0 {
            return SectorEvent::Unchanged;
        }
        let repl_bytes = spoof::bytes(&orig_bytes, seed);
        let new = u32::from_le_bytes(repl_bytes);
        sector[0x1B8..0x1BC].copy_from_slice(&repl_bytes);
        SectorEvent::MbrSpoofed { old, new }
    }

    /// Inspects a GPT header read-only to locate the partition entry array so
    /// partition VBRs (NTFS/FAT) can be discovered and spoofed.
    ///
    /// The GPT `DiskGUID` itself is intentionally left untouched: `winload.efi`
    /// reads it via UEFI before `ExitBootServices` and passes it to
    /// `ntoskrnl.exe` in the loader block, so mutating it after
    /// `ExitBootServices` causes `INACCESSIBLE_BOOT_DEVICE` (`0x7B`).
    fn scan_gpt_header(&mut self, sector: &[u8]) {
        if sector.len() < GPT_MIN_HEADER_SIZE || &sector[0..8] != b"EFI PART" {
            return;
        }
        let header_size =
            u32::from_le_bytes([sector[12], sector[13], sector[14], sector[15]]) as usize;
        if header_size < GPT_MIN_HEADER_SIZE || header_size > sector.len() {
            return;
        }

        let part_lba = u64::from_le_bytes([
            sector[0x48],
            sector[0x49],
            sector[0x4A],
            sector[0x4B],
            sector[0x4C],
            sector[0x4D],
            sector[0x4E],
            sector[0x4F],
        ]);
        let num_entries =
            u32::from_le_bytes([sector[0x50], sector[0x51], sector[0x52], sector[0x53]]);
        let entry_size =
            u32::from_le_bytes([sector[0x54], sector[0x55], sector[0x56], sector[0x57]]);
        if part_lba > 1 && num_entries > 0 && entry_size >= 128 {
            let total_bytes = u64::from(num_entries).saturating_mul(u64::from(entry_size));
            let blk = self.block_bytes() as u64;
            let sectors = total_bytes.div_ceil(blk);
            let clamped = u32::try_from(sectors.min(u64::from(MAX_GPT_ENTRY_SECTORS)))
                .unwrap_or(MAX_GPT_ENTRY_SECTORS);
            self.watch(part_lba, clamped, LbaKind::GptEntries);
        }
    }

    fn scan_gpt_entries(&mut self, sector: &[u8]) {
        const ENTRY_SIZE: usize = 128;
        let mut off = 0usize;
        while off + ENTRY_SIZE <= sector.len() {
            let entry = &sector[off..off + ENTRY_SIZE];
            let unused = entry[0..16].iter().all(|&b| b == 0);
            if !unused {
                let start_lba = u64::from_le_bytes([
                    entry[32], entry[33], entry[34], entry[35], entry[36], entry[37], entry[38],
                    entry[39],
                ]);
                if start_lba > 1 {
                    self.watch(
                        start_lba,
                        1,
                        LbaKind::Vbr {
                            partition_start: Some(start_lba),
                        },
                    );
                }
            }
            off += ENTRY_SIZE;
        }
    }

    fn process_vbr(
        &mut self,
        lba: u64,
        partition_start: Option<u64>,
        sector: &mut [u8],
        seed: &Seed,
    ) -> SectorEvent {
        if sector.len() < 512 {
            return SectorEvent::Unchanged;
        }
        if &sector[3..11] == b"NTFS    " {
            let orig_bytes = [
                sector[0x48],
                sector[0x49],
                sector[0x4A],
                sector[0x4B],
                sector[0x4C],
                sector[0x4D],
                sector[0x4E],
                sector[0x4F],
            ];
            let old = u64::from_le_bytes(orig_bytes);
            if let Some(start) = partition_start {
                let total_sectors = u64::from_le_bytes([
                    sector[0x28],
                    sector[0x29],
                    sector[0x2A],
                    sector[0x2B],
                    sector[0x2C],
                    sector[0x2D],
                    sector[0x2E],
                    sector[0x2F],
                ]);
                if total_sectors > 0
                    && let Some(bk) = start.checked_add(total_sectors)
                {
                    self.watch(
                        bk,
                        1,
                        LbaKind::Vbr {
                            partition_start: None,
                        },
                    );
                }
            }
            let repl_bytes = spoof::bytes(&orig_bytes, seed);
            let new = u64::from_le_bytes(repl_bytes);
            if new == old {
                return SectorEvent::Unchanged;
            }
            sector[0x48..0x50].copy_from_slice(&repl_bytes);
            return SectorEvent::NtfsSpoofed { lba, old, new };
        }
        if &sector[0x52..0x5A] == b"FAT32   " {
            let orig_bytes = [sector[0x43], sector[0x44], sector[0x45], sector[0x46]];
            let old = u32::from_le_bytes(orig_bytes);
            if let Some(start) = partition_start {
                let bk_sec = u64::from(u16::from_le_bytes([sector[0x32], sector[0x33]]));
                if bk_sec > 0
                    && bk_sec != 0xFFFF
                    && let Some(bk) = start.checked_add(bk_sec)
                {
                    self.watch(
                        bk,
                        1,
                        LbaKind::Vbr {
                            partition_start: None,
                        },
                    );
                }
            }
            let repl_bytes = spoof::bytes(&orig_bytes, seed);
            let new = u32::from_le_bytes(repl_bytes);
            if new == old {
                return SectorEvent::Unchanged;
            }
            sector[0x43..0x47].copy_from_slice(&repl_bytes);
            return SectorEvent::FatSpoofed { lba, old, new };
        }
        if &sector[0x36..0x3B] == b"FAT16"
            || &sector[0x36..0x3B] == b"FAT12"
            || &sector[0x36..0x3B] == b"FAT  "
        {
            let orig_bytes = [sector[0x27], sector[0x28], sector[0x29], sector[0x2A]];
            let old = u32::from_le_bytes(orig_bytes);
            let repl_bytes = spoof::bytes(&orig_bytes, seed);
            let new = u32::from_le_bytes(repl_bytes);
            if new == old {
                return SectorEvent::Unchanged;
            }
            sector[0x27..0x2B].copy_from_slice(&repl_bytes);
            return SectorEvent::FatSpoofed { lba, old, new };
        }
        SectorEvent::Unchanged
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_gpt_header(disk_guid: [u8; 16], alt_lba: u64) -> [u8; 512] {
        let mut hdr = [0u8; 512];
        hdr[0..8].copy_from_slice(b"EFI PART");
        hdr[12..16].copy_from_slice(&92u32.to_le_bytes());
        hdr[0x20..0x28].copy_from_slice(&alt_lba.to_le_bytes());
        hdr[0x38..0x48].copy_from_slice(&disk_guid);
        hdr[0x48..0x50].copy_from_slice(&2u64.to_le_bytes());
        hdr[0x50..0x54].copy_from_slice(&128u32.to_le_bytes());
        hdr[0x54..0x58].copy_from_slice(&128u32.to_le_bytes());
        hdr
    }

    #[test]
    fn scans_gpt_header_read_only_and_watches_partition_entries() {
        let seed = Seed::new([0x42; 16]);
        let mut meta = DiskMeta::new();
        let orig_guid = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];

        let mut primary = sample_gpt_header(orig_guid, 10_000);
        assert_eq!(
            meta.process_sector(1, &mut primary, &seed),
            SectorEvent::Unchanged
        );
        assert_eq!(&primary[0x38..0x48], &orig_guid);
        assert!(meta.overlaps(2, 1));
    }

    #[test]
    fn discovers_ntfs_vbr_from_gpt_entries_and_spoofs_primary_and_backup() {
        let seed = Seed::new([0x7A; 16]);
        let mut meta = DiskMeta::new();
        let mut primary = sample_gpt_header([0xAA; 16], 500_000);
        let _ = meta.process_sector(1, &mut primary, &seed);

        let mut entries = [0u8; 512];
        entries[0..16].copy_from_slice(&[0xEB; 16]); // non-zero TypeGUID
        entries[32..40].copy_from_slice(&2048u64.to_le_bytes()); // StartingLBA
        assert_eq!(
            meta.process_sector(2, &mut entries, &seed),
            SectorEvent::Unchanged
        );
        assert!(meta.overlaps(2048, 1));

        let mut vbr = [0u8; 512];
        vbr[3..11].copy_from_slice(b"NTFS    ");
        vbr[0x28..0x30].copy_from_slice(&100_000u64.to_le_bytes());
        vbr[0x48..0x50].copy_from_slice(&0x1122_3344_5566_7788u64.to_le_bytes());
        let ev1 = meta.process_sector(2048, &mut vbr, &seed);
        assert!(matches!(ev1, SectorEvent::NtfsSpoofed { lba: 2048, .. }));

        // Backup NTFS VBR at 2048 + 100_000 must now be watched and spoofed
        // identically.
        assert!(meta.overlaps(102_048, 1));
        let mut bk = [0u8; 512];
        bk[3..11].copy_from_slice(b"NTFS    ");
        bk[0x48..0x50].copy_from_slice(&0x1122_3344_5566_7788u64.to_le_bytes());
        let ev2 = meta.process_sector(102_048, &mut bk, &seed);
        assert!(matches!(ev2, SectorEvent::NtfsSpoofed { lba: 102_048, .. }));
        assert_eq!(&vbr[0x48..0x50], &bk[0x48..0x50]);
    }

    #[test]
    fn leaves_protective_mbr_zero_signature_alone_and_spoofs_nonzero_mbr() {
        let seed = Seed::new([0x11; 16]);
        let mut meta = DiskMeta::new();
        let mut protective = [0u8; 512];
        protective[510] = 0x55;
        protective[511] = 0xAA;
        assert_eq!(
            meta.process_sector(0, &mut protective, &seed),
            SectorEvent::Unchanged
        );

        let mut mbr = protective;
        mbr[0x1B8..0x1BC].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
        assert!(matches!(
            meta.process_sector(0, &mut mbr, &seed),
            SectorEvent::MbrSpoofed {
                old: 0xDEAD_BEEF,
                ..
            }
        ));
        assert_ne!(&mbr[0x1B8..0x1BC], &0xDEAD_BEEFu32.to_le_bytes());
    }
}
