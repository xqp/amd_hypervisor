//! Pure binary parsers, CRC-32 calculation, and in-place patchers for MBR,
//! GPT, NTFS, FAT32, and FAT16/12 on-disk structures.

use anyhow::{Result, bail};

/// Boot sector / MBR trailing signature bytes (`0x55AA`).
const BOOT_SIG_OFFSET: usize = 510;
/// MBR 32-bit disk signature offset inside LBA 0.
const MBR_SIG_OFFSET: usize = 0x1B8;
/// GPT header signature (`"EFI PART"`).
const GPT_SIGNATURE: &[u8; 8] = b"EFI PART";
/// Minimum valid GPT header size per UEFI 2.10.
const GPT_MIN_HEADER_SIZE: usize = 92;

/// Detected filesystem kind for a volume boot record (VBR).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VolumeFs {
    /// NTFS (64-bit volume serial at offset `0x48..0x50`).
    Ntfs,
    /// FAT32 (32-bit `BS_VolID` at offset `0x43..0x47`).
    Fat32,
    /// FAT16 / FAT12 (32-bit `BS_VolID` at offset `0x27..0x2B`).
    Fat16,
}

impl VolumeFs {
    /// Short display label for the filesystem.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Ntfs => "NTFS",
            Self::Fat32 => "FAT32",
            Self::Fat16 => "FAT16/12",
        }
    }
}

/// Summary of a parsed or patched VBR volume serial.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VbrPatchInfo {
    /// Detected filesystem kind.
    pub fs: VolumeFs,
    /// Previous serial formatted as uppercase hex (`16` chars for NTFS, `8` for
    /// FAT).
    pub old_serial: String,
    /// New serial formatted as uppercase hex.
    pub new_serial: String,
    /// Optional byte offset of the backup boot sector on the same volume.
    pub backup_offset: Option<u64>,
}

/// Standard IEEE 802.3 CRC-32 (`0xEDB8_8320`), used by UEFI GPT headers.
#[must_use]
pub fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// Parse a canonical `8-4-4-4-12` GUID string into UEFI/Windows mixed-endian
/// 16-byte layout.
///
/// # Errors
///
/// Returns an error if `text` is not a valid `8-4-4-4-12` hexadecimal GUID.
pub fn parse_guid(text: &str) -> Result<[u8; 16]> {
    let trimmed = text.trim().trim_matches(['{', '}']);
    let parts: Vec<&str> = trimmed.split('-').collect();
    if parts.len() != 5
        || parts[0].len() != 8
        || parts[1].len() != 4
        || parts[2].len() != 4
        || parts[3].len() != 4
        || parts[4].len() != 12
    {
        bail!("GUID muss im Format 8-4-4-4-12 (Hex) sein, erhalten: '{text}'");
    }

    let d1 = u32::from_str_radix(parts[0], 16)?;
    let d2 = u16::from_str_radix(parts[1], 16)?;
    let d3 = u16::from_str_radix(parts[2], 16)?;
    let d4_hi = u16::from_str_radix(parts[3], 16)?;
    let d4_lo = u64::from_str_radix(parts[4], 16)?;

    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&d1.to_le_bytes());
    out[4..6].copy_from_slice(&d2.to_le_bytes());
    out[6..8].copy_from_slice(&d3.to_le_bytes());
    out[8..10].copy_from_slice(&d4_hi.to_be_bytes());
    out[10..16].copy_from_slice(&d4_lo.to_be_bytes()[2..8]);
    Ok(out)
}

/// Format a UEFI/Windows mixed-endian 16-byte GUID as canonical uppercase
/// `8-4-4-4-12`.
#[must_use]
pub fn format_guid(raw: &[u8; 16]) -> String {
    let d1 = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
    let d2 = u16::from_le_bytes([raw[4], raw[5]]);
    let d3 = u16::from_le_bytes([raw[6], raw[7]]);
    format!(
        "{d1:08X}-{d2:04X}-{d3:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15]
    )
}

/// Parse an 8-hex-digit 32-bit MBR signature (with optional `0x` prefix).
///
/// # Errors
///
/// Returns an error if `text` is not a valid 32-bit hexadecimal integer.
pub fn parse_hex_u32(text: &str) -> Result<u32> {
    let clean = text
        .trim()
        .strip_prefix("0x")
        .or_else(|| text.trim().strip_prefix("0X"))
        .unwrap_or_else(|| text.trim())
        .replace('-', "");
    if clean.is_empty() || clean.len() > 8 {
        bail!("32-Bit-Hexwert erwartet (max. 8 Hex-Zeichen), erhalten: '{text}'");
    }
    Ok(u32::from_str_radix(&clean, 16)?)
}

/// Parse a 16-hex-digit 64-bit NTFS volume serial (with optional `0x` prefix).
///
/// # Errors
///
/// Returns an error if `text` is not a 16-character hexadecimal integer.
pub fn parse_hex_u64_exact(text: &str) -> Result<u64> {
    let clean = text
        .trim()
        .strip_prefix("0x")
        .or_else(|| text.trim().strip_prefix("0X"))
        .unwrap_or_else(|| text.trim())
        .replace('-', "");
    if clean.len() != 16 {
        bail!(
            "NTFS Volume Serial muss exakt 16 Hex-Zeichen (64 Bit) haben, erhalten: '{text}' ({} Zeichen)",
            clean.len()
        );
    }
    Ok(u64::from_str_radix(&clean, 16)?)
}

/// Validate LBA 0 and replace the 32-bit MBR disk signature at `0x1B8..0x1BC`,
/// returning the previous signature.
///
/// # Errors
///
/// Returns an error if the sector is shorter than 512 bytes or lacks the
/// `0x55AA` boot signature.
pub fn patch_mbr_signature(sector: &mut [u8], new_sig: u32) -> Result<u32> {
    if sector.len() < 512 {
        bail!("LBA-0-Puffer zu klein ({} Bytes)", sector.len());
    }
    if sector[BOOT_SIG_OFFSET] != 0x55 || sector[BOOT_SIG_OFFSET + 1] != 0xAA {
        bail!("Keine gueltige MBR-Boot-Signatur (0x55AA) in LBA 0 gefunden");
    }
    let old = u32::from_le_bytes([
        sector[MBR_SIG_OFFSET],
        sector[MBR_SIG_OFFSET + 1],
        sector[MBR_SIG_OFFSET + 2],
        sector[MBR_SIG_OFFSET + 3],
    ]);
    sector[MBR_SIG_OFFSET..MBR_SIG_OFFSET + 4].copy_from_slice(&new_sig.to_le_bytes());
    Ok(old)
}

/// Validate a GPT header sector (`"EFI PART"` + existing CRC-32), replace its
/// Disk GUID at `0x38..0x48`, and recompute `HeaderCRC32` (`0x10..0x14`).
///
/// Returns `(old_guid, new_crc32, alternate_lba)`.
///
/// # Errors
///
/// Returns an error if the signature, header size, or existing CRC-32 is
/// invalid.
pub fn patch_gpt_header_guid(
    sector: &mut [u8],
    new_guid: [u8; 16],
) -> Result<([u8; 16], u32, u64)> {
    if sector.len() < GPT_MIN_HEADER_SIZE || &sector[0..8] != GPT_SIGNATURE {
        bail!("Kein gueltiger GPT-Header ('EFI PART') gefunden");
    }
    let header_size = u32::from_le_bytes([sector[12], sector[13], sector[14], sector[15]]) as usize;
    if header_size < GPT_MIN_HEADER_SIZE || header_size > sector.len() {
        bail!("Ungueltige GPT-Header-Groesse: {header_size}");
    }

    let stored_crc = u32::from_le_bytes([sector[16], sector[17], sector[18], sector[19]]);
    sector[16..20].copy_from_slice(&[0u8; 4]);
    let computed_crc = crc32_ieee(&sector[..header_size]);
    sector[16..20].copy_from_slice(&stored_crc.to_le_bytes());
    if stored_crc != computed_crc {
        bail!(
            "Bestehende GPT-Header-CRC32 ist ungueltig (gespeichert={stored_crc:#010X}, berechnet={computed_crc:#010X}); Abbruch zum Schutz der Partitionstabelle"
        );
    }

    let alt_lba = u64::from_le_bytes([
        sector[0x20],
        sector[0x21],
        sector[0x22],
        sector[0x23],
        sector[0x24],
        sector[0x25],
        sector[0x26],
        sector[0x27],
    ]);

    let mut old_guid = [0u8; 16];
    old_guid.copy_from_slice(&sector[0x38..0x48]);

    sector[0x38..0x48].copy_from_slice(&new_guid);
    sector[16..20].copy_from_slice(&[0u8; 4]);
    let new_crc = crc32_ieee(&sector[..header_size]);
    sector[16..20].copy_from_slice(&new_crc.to_le_bytes());

    Ok((old_guid, new_crc, alt_lba))
}

/// Detect the filesystem in a 512-byte VBR sector (`NTFS`, `FAT32`, or
/// `FAT16/12`).
#[must_use]
pub fn detect_vbr_fs(vbr: &[u8]) -> Option<VolumeFs> {
    if vbr.len() < 512 {
        return None;
    }
    if &vbr[3..11] == b"NTFS    " {
        return Some(VolumeFs::Ntfs);
    }
    if &vbr[0x52..0x5A] == b"FAT32   " {
        return Some(VolumeFs::Fat32);
    }
    if &vbr[0x36..0x3B] == b"FAT16" || &vbr[0x36..0x3B] == b"FAT12" || &vbr[0x36..0x3B] == b"FAT  "
    {
        return Some(VolumeFs::Fat16);
    }
    None
}

/// Patch the volume serial inside a VBR sector for NTFS (`0x48`, 64-bit),
/// FAT32 (`0x43`, 32-bit), or FAT16/12 (`0x27`, 32-bit).
///
/// # Errors
///
/// Returns an error if the VBR filesystem is unsupported or `serial_hex` does
/// not match the required bit width.
pub fn patch_vbr_serial(vbr: &mut [u8], serial_hex: &str) -> Result<VbrPatchInfo> {
    let Some(fs) = detect_vbr_fs(vbr) else {
        bail!("Unbekannter VBR-Bootsektor (weder NTFS noch FAT32/FAT16)");
    };

    let bytes_per_sector = u64::from(u16::from_le_bytes([vbr[0x0B], vbr[0x0C]]));
    match fs {
        VolumeFs::Ntfs => {
            let new_val = parse_hex_u64_exact(serial_hex)?;
            let old_val = u64::from_le_bytes([
                vbr[0x48], vbr[0x49], vbr[0x4A], vbr[0x4B], vbr[0x4C], vbr[0x4D], vbr[0x4E],
                vbr[0x4F],
            ]);
            vbr[0x48..0x50].copy_from_slice(&new_val.to_le_bytes());

            let total_sectors = u64::from_le_bytes([
                vbr[0x28], vbr[0x29], vbr[0x2A], vbr[0x2B], vbr[0x2C], vbr[0x2D], vbr[0x2E],
                vbr[0x2F],
            ]);
            let backup_offset = if bytes_per_sector >= 512 && total_sectors > 0 {
                total_sectors.checked_mul(bytes_per_sector)
            } else {
                None
            };

            Ok(VbrPatchInfo {
                fs,
                old_serial: format!("{old_val:016X}"),
                new_serial: format!("{new_val:016X}"),
                backup_offset,
            })
        }
        VolumeFs::Fat32 => {
            let new_val = parse_hex_u32(serial_hex)?;
            let old_val = u32::from_le_bytes([vbr[0x43], vbr[0x44], vbr[0x45], vbr[0x46]]);
            vbr[0x43..0x47].copy_from_slice(&new_val.to_le_bytes());

            let bk_sec = u64::from(u16::from_le_bytes([vbr[0x32], vbr[0x33]]));
            let backup_offset = if bytes_per_sector >= 512 && bk_sec > 0 && bk_sec != 0xFFFF {
                bk_sec.checked_mul(bytes_per_sector)
            } else {
                None
            };

            Ok(VbrPatchInfo {
                fs,
                old_serial: format!("{old_val:08X}"),
                new_serial: format!("{new_val:08X}"),
                backup_offset,
            })
        }
        VolumeFs::Fat16 => {
            let new_val = parse_hex_u32(serial_hex)?;
            let old_val = u32::from_le_bytes([vbr[0x27], vbr[0x28], vbr[0x29], vbr[0x2A]]);
            vbr[0x27..0x2B].copy_from_slice(&new_val.to_le_bytes());

            Ok(VbrPatchInfo {
                fs,
                old_serial: format!("{old_val:08X}"),
                new_serial: format!("{new_val:08X}"),
                backup_offset: None,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32_matches_standard_check_value() {
        assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn guid_parse_and_format_roundtrip() {
        let g = "76543210-BA98-FEDC-0102-030405060708";
        let bytes = parse_guid(g).unwrap();
        assert_eq!(format_guid(&bytes), g);
        assert!(parse_guid("not-a-guid").is_err());
    }

    #[test]
    fn patches_mbr_signature_and_rejects_missing_55aa() {
        let mut sector = [0u8; 512];
        assert!(patch_mbr_signature(&mut sector, 0x1234_5678).is_err());

        sector[510] = 0x55;
        sector[511] = 0xAA;
        sector[0x1B8..0x1BC].copy_from_slice(&0xAABB_CCDDu32.to_le_bytes());
        let old = patch_mbr_signature(&mut sector, 0x1234_5678).unwrap();
        assert_eq!(old, 0xAABB_CCDD);
        assert_eq!(&sector[0x1B8..0x1BC], &0x1234_5678u32.to_le_bytes());
    }

    #[test]
    fn patches_gpt_header_guid_and_updates_crc32() {
        let mut hdr = [0u8; 512];
        hdr[0..8].copy_from_slice(GPT_SIGNATURE);
        hdr[12..16].copy_from_slice(&92u32.to_le_bytes());
        hdr[0x20..0x28].copy_from_slice(&999u64.to_le_bytes());
        let orig_guid = parse_guid("11111111-2222-3333-4444-555555555555").unwrap();
        hdr[0x38..0x48].copy_from_slice(&orig_guid);
        let init_crc = crc32_ieee(&hdr[..92]);
        hdr[16..20].copy_from_slice(&init_crc.to_le_bytes());

        let new_guid = parse_guid("AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE").unwrap();
        let (old, new_crc, alt_lba) = patch_gpt_header_guid(&mut hdr, new_guid).unwrap();
        assert_eq!(old, orig_guid);
        assert_eq!(alt_lba, 999);
        assert_ne!(new_crc, init_crc);
        assert_eq!(&hdr[0x38..0x48], &new_guid);

        // Second patch must accept our freshly computed CRC32.
        let (old2, _, _) = patch_gpt_header_guid(&mut hdr, orig_guid).unwrap();
        assert_eq!(old2, new_guid);

        // Corrupting a byte must be rejected.
        hdr[0x38] ^= 0xFF;
        assert!(patch_gpt_header_guid(&mut hdr, new_guid).is_err());
    }

    #[test]
    fn patches_ntfs_fat32_and_fat16_vbr_serials() {
        let mut ntfs = [0u8; 512];
        ntfs[3..11].copy_from_slice(b"NTFS    ");
        ntfs[0x0B..0x0D].copy_from_slice(&512u16.to_le_bytes());
        ntfs[0x28..0x30].copy_from_slice(&2048u64.to_le_bytes());
        ntfs[0x48..0x50].copy_from_slice(&0x1122_3344_5566_7788u64.to_le_bytes());

        assert!(patch_vbr_serial(&mut ntfs, "12345678").is_err());
        let info = patch_vbr_serial(&mut ntfs, "AABBCCDDEEFF0011").unwrap();
        assert_eq!(info.fs, VolumeFs::Ntfs);
        assert_eq!(info.old_serial, "1122334455667788");
        assert_eq!(info.new_serial, "AABBCCDDEEFF0011");
        assert_eq!(info.backup_offset, Some(2048 * 512));
        assert_eq!(&ntfs[0x48..0x50], &0xAABB_CCDD_EEFF_0011u64.to_le_bytes());

        let mut fat32 = [0u8; 512];
        fat32[0x0B..0x0D].copy_from_slice(&512u16.to_le_bytes());
        fat32[0x32..0x34].copy_from_slice(&6u16.to_le_bytes());
        fat32[0x52..0x5A].copy_from_slice(b"FAT32   ");
        fat32[0x43..0x47].copy_from_slice(&0x1234_5678u32.to_le_bytes());
        let f32 = patch_vbr_serial(&mut fat32, "DEAD-BEEF").unwrap();
        assert_eq!(f32.fs, VolumeFs::Fat32);
        assert_eq!(f32.old_serial, "12345678");
        assert_eq!(f32.new_serial, "DEADBEEF");
        assert_eq!(f32.backup_offset, Some(6 * 512));

        let mut fat16 = [0u8; 512];
        fat16[0x36..0x3B].copy_from_slice(b"FAT16");
        fat16[0x27..0x2B].copy_from_slice(&0x0102_0304u32.to_le_bytes());
        let f16 = patch_vbr_serial(&mut fat16, "CAFEBABE").unwrap();
        assert_eq!(f16.fs, VolumeFs::Fat16);
        assert_eq!(f16.old_serial, "01020304");
        assert_eq!(f16.new_serial, "CAFEBABE");
        assert_eq!(f16.backup_offset, None);
    }
}
