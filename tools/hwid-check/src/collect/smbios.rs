//! SMBIOS (`RSMB`) firmware table parser and ACPI security table presence
//! probe.

use crate::report::sha256_hex;

/// Parsed SMBIOS Type 17 memory device (DIMM).
#[derive(Clone, Debug, Default)]
pub struct DimmInfo {
    /// Device locator string (e.g. `"DIMM_A1"`).
    pub locator: String,
    /// Manufacturer string.
    pub manufacturer: String,
    /// Serial number string.
    pub serial: String,
    /// Part number string.
    pub part_number: String,
    /// Asset tag string.
    pub asset_tag: String,
    /// Configured size in MiB (0 means unpopulated slot).
    pub size_mib: u32,
}

/// Parsed ACPI `TPM2` table metadata.
#[derive(Clone, Debug, Default)]
pub struct AcpiTpm2Info {
    /// Platform class (`0` = client, `1` = server).
    pub platform_class: u16,
    /// Physical address of the TPM2 control area.
    pub control_area: u64,
    /// Start method (`2` = ACPI, `6` = TIS/MMIO, `7` = CRB, `8` = CRB+SMC).
    pub start_method: u32,
    /// ACPI OEM ID (6 ASCII bytes).
    pub oem_id: String,
    /// ACPI OEM Table ID (8 ASCII bytes).
    pub oem_table_id: String,
}

/// Parsed ACPI IOMMU (`DMAR` or `IVRS`) table summary.
#[derive(Clone, Debug, Default)]
pub struct AcpiIommuInfo {
    /// Table signature (`"DMAR"` or `"IVRS"`).
    pub table: String,
    /// Primary hardware unit count (`DRHD` for DMAR, `IVHD` for IVRS).
    pub unit_count: u32,
    /// Secondary memory-region count (`RMRR` for DMAR, `IVMD` for IVRS).
    pub region_count: u32,
    /// SHA-256 hex digest of the raw ACPI table.
    pub sha256: String,
}

/// Collected SMBIOS identity fields and ACPI table presence.
#[derive(Clone, Debug, Default)]
pub struct SmbiosAcpiReport {
    /// Error message if SMBIOS could not be read.
    pub error: Option<String>,
    /// SHA-256 of the raw SMBIOS table bytes.
    pub raw_sha256: Option<String>,
    /// Type 0 BIOS vendor.
    pub bios_vendor: String,
    /// Type 0 BIOS version.
    pub bios_version: String,
    /// Type 0 BIOS release date.
    pub bios_release_date: String,
    /// Type 1 system manufacturer.
    pub system_manufacturer: String,
    /// Type 1 system product name.
    pub system_product: String,
    /// Type 1 system serial number.
    pub system_serial: String,
    /// Type 1 system UUID formatted as standard hyphenated string.
    pub system_uuid: Option<String>,
    /// Type 2 baseboard manufacturer.
    pub baseboard_manufacturer: String,
    /// Type 2 baseboard product.
    pub baseboard_product: String,
    /// Type 2 baseboard serial number.
    pub baseboard_serial: String,
    /// Type 3 chassis serial number.
    pub chassis_serial: String,
    /// Type 3 chassis asset tag.
    pub chassis_asset_tag: String,
    /// Type 4 processor version.
    pub processor_version: String,
    /// Type 4 processor serial number.
    pub processor_serial: String,
    /// Type 4 processor ID (64-bit).
    pub processor_id: Option<u64>,
    /// Populated Type 17 DIMM records.
    pub dimms: Vec<DimmInfo>,
    /// Present ACPI tables among `DMAR`, `IVRS`, `TPM2`, `TCPA`.
    pub acpi_tables_present: Vec<String>,
    /// Parsed `TPM2` ACPI table details, if present.
    pub acpi_tpm2: Option<AcpiTpm2Info>,
    /// Parsed `DMAR` or `IVRS` IOMMU ACPI table details, if present.
    pub acpi_iommu: Option<AcpiIommuInfo>,
}

/// Read SMBIOS and ACPI tables from Windows firmware interfaces.
#[must_use]
pub fn collect() -> SmbiosAcpiReport {
    #[cfg(windows)]
    {
        collect_windows()
    }
    #[cfg(not(windows))]
    {
        SmbiosAcpiReport {
            error: Some("nur unter Windows verfuegbar".to_owned()),
            ..Default::default()
        }
    }
}

#[cfg(windows)]
fn collect_windows() -> SmbiosAcpiReport {
    let mut report = SmbiosAcpiReport::default();

    let rsmb_sig = u32::from_be_bytes(*b"RSMB");
    match read_firmware_table(rsmb_sig, 0) {
        Ok(raw) if raw.len() > 8 => {
            let table_bytes = &raw[8..];
            report.raw_sha256 = Some(sha256_hex(table_bytes));
            parse_smbios_table(table_bytes, &mut report);
        }
        Ok(_) => {
            report.error = Some("RSMB-Tabelle zu kurz".to_owned());
        }
        Err(err) => {
            report.error = Some(err);
        }
    }

    let acpi_sig = u32::from_be_bytes(*b"ACPI");
    for name in [b"DMAR", b"IVRS", b"TPM2", b"TCPA"] {
        let table_id = u32::from_le_bytes(*name);
        if let Ok(bytes) = read_firmware_table(acpi_sig, table_id) {
            let label = String::from_utf8_lossy(name).into_owned();
            report.acpi_tables_present.push(label);
            match name {
                b"TPM2" => report.acpi_tpm2 = parse_acpi_tpm2(&bytes),
                b"DMAR" => report.acpi_iommu = parse_acpi_dmar(&bytes),
                b"IVRS" => report.acpi_iommu = parse_acpi_ivrs(&bytes),
                _ => {}
            }
        }
    }

    report
}

#[cfg(windows)]
fn read_firmware_table(provider: u32, table_id: u32) -> Result<Vec<u8>, String> {
    use windows_sys::Win32::{
        Foundation::GetLastError, System::SystemInformation::GetSystemFirmwareTable,
    };

    // SAFETY: Passing null buffer with size 0 queries the required buffer size.
    let needed = unsafe { GetSystemFirmwareTable(provider, table_id, core::ptr::null_mut(), 0) };
    if needed == 0 {
        // SAFETY: `GetLastError` is thread-local and always safe.
        let err = unsafe { GetLastError() };
        return Err(format!(
            "GetSystemFirmwareTable({provider:#x}, {table_id:#x}) fehlgeschlagen (err={err})"
        ));
    }
    let mut buf = vec![0u8; needed as usize];
    // SAFETY: `buf` has exact length `needed` bytes and is valid for writes.
    let written = unsafe { GetSystemFirmwareTable(provider, table_id, buf.as_mut_ptr(), needed) };
    if written == 0 {
        return Err(format!(
            "GetSystemFirmwareTable({provider:#x}, {table_id:#x}) lieferte 0 Bytes"
        ));
    }
    buf.truncate(written as usize);
    Ok(buf)
}

/// Parse an ACPI `TPM2` table (`>= 52` bytes).
#[must_use]
pub fn parse_acpi_tpm2(bytes: &[u8]) -> Option<AcpiTpm2Info> {
    if bytes.len() < 52 || &bytes[0..4] != b"TPM2" {
        return None;
    }
    let oem_id = String::from_utf8_lossy(&bytes[10..16]).trim().to_owned();
    let oem_table_id = String::from_utf8_lossy(&bytes[16..24]).trim().to_owned();
    let platform_class = u16::from_le_bytes([bytes[36], bytes[37]]);
    let control_area = u64::from_le_bytes([
        bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
    ]);
    let start_method = u32::from_le_bytes([bytes[48], bytes[49], bytes[50], bytes[51]]);
    Some(AcpiTpm2Info {
        platform_class,
        control_area,
        start_method,
        oem_id,
        oem_table_id,
    })
}

/// Parse an Intel VT-d ACPI `DMAR` table (`DRHD` + `RMRR` subtable counts).
#[must_use]
pub fn parse_acpi_dmar(bytes: &[u8]) -> Option<AcpiIommuInfo> {
    if bytes.len() < 48 || &bytes[0..4] != b"DMAR" {
        return None;
    }
    let mut drhd = 0u32;
    let mut rmrr = 0u32;
    let mut off = 48usize;
    while off + 4 <= bytes.len() {
        let kind = u16::from_le_bytes([bytes[off], bytes[off + 1]]);
        let len = usize::from(u16::from_le_bytes([bytes[off + 2], bytes[off + 3]]));
        if len < 4 || off + len > bytes.len() {
            break;
        }
        match kind {
            0 => drhd += 1,
            1 => rmrr += 1,
            _ => {}
        }
        off += len;
    }
    Some(AcpiIommuInfo {
        table: "DMAR".to_owned(),
        unit_count: drhd,
        region_count: rmrr,
        sha256: sha256_hex(bytes),
    })
}

/// Parse an AMD-Vi ACPI `IVRS` table (`IVHD` + `IVMD` subtable counts).
#[must_use]
pub fn parse_acpi_ivrs(bytes: &[u8]) -> Option<AcpiIommuInfo> {
    if bytes.len() < 48 || &bytes[0..4] != b"IVRS" {
        return None;
    }
    let mut hw_units = 0u32;
    let mut mem_regions = 0u32;
    let mut off = 48usize;
    while off + 4 <= bytes.len() {
        let kind = bytes[off];
        let len = usize::from(u16::from_le_bytes([bytes[off + 2], bytes[off + 3]]));
        if len < 4 || off + len > bytes.len() {
            break;
        }
        match kind {
            0x10 | 0x11 | 0x40 => hw_units += 1,
            0x20..=0x22 => mem_regions += 1,
            _ => {}
        }
        off += len;
    }
    Some(AcpiIommuInfo {
        table: "IVRS".to_owned(),
        unit_count: hw_units,
        region_count: mem_regions,
        sha256: sha256_hex(bytes),
    })
}

/// Parse raw SMBIOS structure bytes (without the 8-byte `RawSMBIOSData`
/// header).
pub fn parse_smbios_table(table: &[u8], report: &mut SmbiosAcpiReport) {
    let mut pos = 0usize;
    while pos + 4 <= table.len() {
        let kind = table[pos];
        let len = usize::from(table[pos + 1]);
        if len < 4 || pos + len > table.len() {
            break;
        }
        let formatted = &table[pos..pos + len];
        let pool_start = pos + len;
        let Some(pool_end) = find_double_nul(table, pool_start) else {
            break;
        };
        let pool = &table[pool_start..pool_end];

        match kind {
            0 => parse_type0(formatted, pool, report),
            1 => parse_type1(formatted, pool, report),
            2 => parse_type2(formatted, pool, report),
            3 => parse_type3(formatted, pool, report),
            4 => parse_type4(formatted, pool, report),
            17 => {
                if let Some(dimm) = parse_type17(formatted, pool) {
                    report.dimms.push(dimm);
                }
            }
            127 => break,
            _ => {}
        }

        pos = pool_end + 2;
    }
}

fn find_double_nul(table: &[u8], start: usize) -> Option<usize> {
    if start + 1 >= table.len() {
        return None;
    }
    // Empty string pool begins directly with `\0\0`.
    if table[start] == 0 && table[start + 1] == 0 {
        return Some(start);
    }
    let mut i = start;
    while i + 1 < table.len() {
        if table[i] == 0 && table[i + 1] == 0 {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn smbios_string(pool: &[u8], index: u8) -> String {
    if index == 0 || pool.is_empty() {
        return String::new();
    }
    pool.split(|&b| b == 0)
        .nth(usize::from(index - 1))
        .map(|s| String::from_utf8_lossy(s).trim().to_owned())
        .unwrap_or_default()
}

fn parse_type0(fmt: &[u8], pool: &[u8], report: &mut SmbiosAcpiReport) {
    if fmt.len() >= 9 {
        report.bios_vendor = smbios_string(pool, fmt[4]);
        report.bios_version = smbios_string(pool, fmt[5]);
        report.bios_release_date = smbios_string(pool, fmt[8]);
    }
}

fn parse_type1(fmt: &[u8], pool: &[u8], report: &mut SmbiosAcpiReport) {
    if fmt.len() >= 8 {
        report.system_manufacturer = smbios_string(pool, fmt[4]);
        report.system_product = smbios_string(pool, fmt[5]);
        report.system_serial = smbios_string(pool, fmt[7]);
    }
    if fmt.len() >= 24 {
        let u = &fmt[8..24];
        let d1 = u32::from_le_bytes([u[0], u[1], u[2], u[3]]);
        let d2 = u16::from_le_bytes([u[4], u[5]]);
        let d3 = u16::from_le_bytes([u[6], u[7]]);
        report.system_uuid = Some(format!(
            "{d1:08X}-{d2:04X}-{d3:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
            u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]
        ));
    }
}

fn parse_type2(fmt: &[u8], pool: &[u8], report: &mut SmbiosAcpiReport) {
    if fmt.len() >= 8 {
        report.baseboard_manufacturer = smbios_string(pool, fmt[4]);
        report.baseboard_product = smbios_string(pool, fmt[5]);
        report.baseboard_serial = smbios_string(pool, fmt[7]);
    }
}

fn parse_type3(fmt: &[u8], pool: &[u8], report: &mut SmbiosAcpiReport) {
    if fmt.len() >= 9 {
        report.chassis_serial = smbios_string(pool, fmt[7]);
        report.chassis_asset_tag = smbios_string(pool, fmt[8]);
    }
}

fn parse_type4(fmt: &[u8], pool: &[u8], report: &mut SmbiosAcpiReport) {
    if fmt.len() >= 17 {
        let id_bytes: [u8; 8] = [
            fmt[8], fmt[9], fmt[10], fmt[11], fmt[12], fmt[13], fmt[14], fmt[15],
        ];
        report.processor_id = Some(u64::from_le_bytes(id_bytes));
        report.processor_version = smbios_string(pool, fmt[16]);
    }
    if fmt.len() >= 33 {
        report.processor_serial = smbios_string(pool, fmt[32]);
    }
}

fn parse_type17(fmt: &[u8], pool: &[u8]) -> Option<DimmInfo> {
    if fmt.len() < 27 {
        return None;
    }
    let raw_size = u16::from_le_bytes([fmt[12], fmt[13]]);
    if raw_size == 0 {
        return None;
    }
    let size_mib = if raw_size == 0x7FFF && fmt.len() >= 32 {
        u32::from_le_bytes([fmt[28], fmt[29], fmt[30], fmt[31]]) & 0x7FFF_FFFF
    } else if (raw_size & 0x8000) != 0 {
        u32::from(raw_size & 0x7FFF) / 1024
    } else {
        u32::from(raw_size)
    };
    Some(DimmInfo {
        locator: smbios_string(pool, fmt[16]),
        manufacturer: smbios_string(pool, fmt[23]),
        serial: smbios_string(pool, fmt[24]),
        asset_tag: smbios_string(pool, fmt[25]),
        part_number: smbios_string(pool, fmt[26]),
        size_mib,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_type1_and_type2() {
        let mut table = Vec::new();
        // Type 1: length 24, handle 1, mfr=1, prod=2, ver=0, serial=3, uuid=0x01..=0x10
        table.extend_from_slice(&[1, 24, 1, 0, 1, 2, 0, 3]);
        table.extend_from_slice(&[
            0x78, 0x56, 0x34, 0x12, 0x34, 0x12, 0x78, 0x56, 0x9A, 0xBC, 0xDE, 0xF0, 0x11, 0x22,
            0x33, 0x44,
        ]);
        table.extend_from_slice(b"AcmeCorp\0Workstation\0SYS-123\0\0");
        // Type 2: length 8, handle 2, mfr=1, prod=2, ver=0, serial=3
        table.extend_from_slice(&[2, 8, 2, 0, 1, 2, 0, 3]);
        table.extend_from_slice(b"BoardCo\0B650\0MB-999\0\0");
        // End-of-table Type 127
        table.extend_from_slice(&[127, 4, 3, 0, 0, 0]);

        let mut report = SmbiosAcpiReport::default();
        parse_smbios_table(&table, &mut report);

        assert_eq!(report.system_manufacturer, "AcmeCorp");
        assert_eq!(report.system_product, "Workstation");
        assert_eq!(report.system_serial, "SYS-123");
        assert_eq!(
            report.system_uuid.as_deref(),
            Some("12345678-1234-5678-9ABC-DEF011223344")
        );
        assert_eq!(report.baseboard_manufacturer, "BoardCo");
        assert_eq!(report.baseboard_product, "B650");
        assert_eq!(report.baseboard_serial, "MB-999");
    }
}
