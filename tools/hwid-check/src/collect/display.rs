//! Monitor EDID parser and dual-path collector (Registry vs. SetupAPI/active
//! displays).

use crate::report::sha256_hex;

/// Parsed VESA E-EDID 1.4 fields from a 128-byte base block.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ParsedEdid {
    /// Whether the 8-byte EDID header signature is valid.
    pub header_valid: bool,
    /// Whether the 128-byte modular checksum equals 0.
    pub checksum_valid: bool,
    /// 3-letter PNP manufacturer code (e.g. `"SAM"`, `"DEL"`, `"AUS"`).
    pub manufacturer: String,
    /// 16-bit product code.
    pub product_code: u16,
    /// 32-bit numeric serial number.
    pub serial_number: u32,
    /// Manufacture week (`1..=54`, `255` = model year).
    pub week: u8,
    /// Manufacture year (`1990 + byte`).
    pub year: u16,
    /// ASCII serial string from monitor descriptor tag `0xFF`, if present.
    pub ascii_serial: Option<String>,
    /// Monitor model name from descriptor tag `0xFC`, if present.
    pub monitor_name: Option<String>,
    /// SHA-256 of the raw EDID bytes.
    pub sha256: String,
}

/// One monitor entry with EDID data from registry and/or live `SetupAPI` path.
#[derive(Clone, Debug, Default)]
pub struct MonitorEntry {
    /// Monitor hardware + instance identifier (`<MONITOR_ID>\<INSTANCE>`).
    pub id: String,
    /// EDID parsed from `HKLM\SYSTEM\CurrentControlSet\Enum\DISPLAY\...\EDID`.
    pub registry_edid: Option<ParsedEdid>,
    /// EDID parsed from the active `GUID_DEVINTERFACE_MONITOR` `SetupAPI` path.
    pub live_edid: Option<ParsedEdid>,
}

/// Collected display & monitor HWID report.
#[derive(Clone, Debug, Default)]
pub struct DisplayReport {
    /// Error if monitor enumeration failed.
    pub error: Option<String>,
    /// Discovered monitors.
    pub monitors: Vec<MonitorEntry>,
    /// Active display device strings (GPU descriptions).
    pub display_adapters: Vec<String>,
}

/// Parse a 128-byte (or longer) VESA E-EDID block.
#[must_use]
pub fn parse_edid(bytes: &[u8]) -> Option<ParsedEdid> {
    const HEADER: [u8; 8] = [0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00];
    if bytes.len() < 128 {
        return None;
    }
    let block = &bytes[..128];
    let header_valid = block[..8] == HEADER;
    let sum = block.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
    let checksum_valid = sum == 0;

    let raw_mfr = u16::from_be_bytes([block[8], block[9]]);
    let c1 = (((raw_mfr >> 10) & 0x1F) as u8)
        .wrapping_add(b'A')
        .wrapping_sub(1);
    let c2 = (((raw_mfr >> 5) & 0x1F) as u8)
        .wrapping_add(b'A')
        .wrapping_sub(1);
    let c3 = ((raw_mfr & 0x1F) as u8).wrapping_add(b'A').wrapping_sub(1);
    let manufacturer = String::from_utf8_lossy(&[c1, c2, c3]).into_owned();

    let product_code = u16::from_le_bytes([block[10], block[11]]);
    let serial_number = u32::from_le_bytes([block[12], block[13], block[14], block[15]]);
    let week = block[16];
    let year = 1990u16.saturating_add(u16::from(block[17]));

    let mut ascii_serial = None;
    let mut monitor_name = None;
    for slot in 0..4usize {
        let desc = &block[54 + slot * 18..54 + (slot + 1) * 18];
        if desc[0] == 0 && desc[1] == 0 && desc[2] == 0 {
            let text = String::from_utf8_lossy(&desc[5..18])
                .trim_matches(|c: char| c == '\n' || c == '\r' || c == '\0' || c == ' ')
                .to_owned();
            if !text.is_empty() {
                match desc[3] {
                    0xFF => ascii_serial = Some(text),
                    0xFC => monitor_name = Some(text),
                    _ => {}
                }
            }
        }
    }

    Some(ParsedEdid {
        header_valid,
        checksum_valid,
        manufacturer,
        product_code,
        serial_number,
        week,
        year,
        ascii_serial,
        monitor_name,
        sha256: sha256_hex(bytes),
    })
}

/// Collect monitor EDID blocks via Registry and `SetupAPI` plus active GPU
/// names.
#[must_use]
pub fn collect() -> DisplayReport {
    #[cfg(windows)]
    {
        collect_windows()
    }
    #[cfg(not(windows))]
    {
        DisplayReport {
            error: Some("nur unter Windows verfuegbar".to_owned()),
            ..Default::default()
        }
    }
}

#[cfg(windows)]
fn collect_windows() -> DisplayReport {
    use std::collections::BTreeMap;

    let mut report = DisplayReport::default();
    let mut by_id: BTreeMap<String, MonitorEntry> = BTreeMap::new();

    for (id, edid) in read_registry_edids() {
        by_id
            .entry(id.clone())
            .or_insert_with(|| MonitorEntry {
                id,
                registry_edid: None,
                live_edid: None,
            })
            .registry_edid = Some(edid);
    }

    for (id, edid) in read_setupapi_monitor_edids() {
        by_id
            .entry(id.clone())
            .or_insert_with(|| MonitorEntry {
                id,
                registry_edid: None,
                live_edid: None,
            })
            .live_edid = Some(edid);
    }

    report.monitors = by_id.into_values().collect();
    report.display_adapters = enumerate_display_adapters();
    report
}

#[cfg(windows)]
fn read_registry_edids() -> Vec<(String, ParsedEdid)> {
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_LOCAL_MACHINE, KEY_READ, REG_BINARY, RegCloseKey, RegOpenKeyExW,
        RegQueryValueExW,
    };

    let mut results = Vec::new();
    let base_path = to_wide("SYSTEM\\CurrentControlSet\\Enum\\DISPLAY");
    let mut base_key: HKEY = core::ptr::null_mut();
    // SAFETY: `base_path` is NUL-terminated UTF-16 and `base_key` is a valid
    // out-pointer.
    if unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            base_path.as_ptr(),
            0,
            KEY_READ,
            &raw mut base_key,
        )
    } != 0
    {
        return results;
    }

    for model in enum_subkeys(base_key) {
        let model_w = to_wide(&model);
        let mut model_key: HKEY = core::ptr::null_mut();
        // SAFETY: `base_key` is open; `model_w` is NUL-terminated UTF-16.
        if unsafe { RegOpenKeyExW(base_key, model_w.as_ptr(), 0, KEY_READ, &raw mut model_key) }
            != 0
        {
            continue;
        }
        for inst in enum_subkeys(model_key) {
            let dp_w = to_wide(&format!("{inst}\\Device Parameters"));
            let mut dp_key: HKEY = core::ptr::null_mut();
            // SAFETY: `model_key` is open; `dp_w` is NUL-terminated UTF-16.
            if unsafe { RegOpenKeyExW(model_key, dp_w.as_ptr(), 0, KEY_READ, &raw mut dp_key) } == 0
            {
                let val_w = to_wide("EDID");
                let mut kind = 0u32;
                let mut data = vec![0u8; 512];
                let mut data_len = u32::try_from(data.len()).unwrap_or(512);
                // SAFETY: `dp_key` is open; `data` is valid for `data_len` bytes.
                if unsafe {
                    RegQueryValueExW(
                        dp_key,
                        val_w.as_ptr(),
                        core::ptr::null(),
                        &raw mut kind,
                        data.as_mut_ptr(),
                        &raw mut data_len,
                    )
                } == 0
                    && kind == REG_BINARY
                {
                    data.truncate(data_len as usize);
                    if let Some(parsed) = parse_edid(&data) {
                        results.push((format!("{model}\\{inst}").to_uppercase(), parsed));
                    }
                }
                // SAFETY: `dp_key` was opened by `RegOpenKeyExW`.
                unsafe { RegCloseKey(dp_key) };
            }
        }
        // SAFETY: `model_key` was opened by `RegOpenKeyExW`.
        unsafe { RegCloseKey(model_key) };
    }

    // SAFETY: `base_key` was opened by `RegOpenKeyExW`.
    unsafe { RegCloseKey(base_key) };
    results
}

#[cfg(windows)]
fn read_setupapi_monitor_edids() -> Vec<(String, ParsedEdid)> {
    use windows_sys::{
        Win32::{
            Devices::DeviceAndDriverInstallation::{
                DICS_FLAG_GLOBAL, DIGCF_DEVICEINTERFACE, DIGCF_PRESENT, DIREG_DEV, SP_DEVINFO_DATA,
                SetupDiDestroyDeviceInfoList, SetupDiEnumDeviceInfo, SetupDiGetClassDevsW,
                SetupDiGetDeviceInstanceIdW, SetupDiOpenDevRegKey,
            },
            Foundation::INVALID_HANDLE_VALUE,
            System::Registry::{KEY_READ, REG_BINARY, RegCloseKey, RegQueryValueExW},
        },
        core::GUID,
    };

    const GUID_DEVINTERFACE_MONITOR: GUID = GUID {
        data1: 0xE6F0_7B5F,
        data2: 0xEE97,
        data3: 0x4A90,
        data4: [0xB0, 0x76, 0x33, 0xF5, 0x7B, 0xF4, 0xEA, 0xA7],
    };

    let mut results = Vec::new();
    let monitor_guid = GUID_DEVINTERFACE_MONITOR;
    // SAFETY: `monitor_guid` is a valid GUID; flags request present monitor
    // interfaces.
    let dev_info = unsafe {
        SetupDiGetClassDevsW(
            &raw const monitor_guid,
            core::ptr::null(),
            core::ptr::null_mut(),
            DIGCF_PRESENT | DIGCF_DEVICEINTERFACE,
        )
    };
    if dev_info == -1 {
        return results;
    }

    let mut idx = 0u32;
    loop {
        let mut data = SP_DEVINFO_DATA {
            cbSize: u32::try_from(size_of::<SP_DEVINFO_DATA>()).unwrap_or(0),
            ClassGuid: GUID::from_u128(0),
            DevInst: 0,
            Reserved: 0,
        };
        // SAFETY: `dev_info` is a valid handle and `data.cbSize` is initialized.
        if unsafe { SetupDiEnumDeviceInfo(dev_info, idx, &raw mut data) } == 0 {
            break;
        }
        idx += 1;

        let mut inst_buf = [0u16; 256];
        // SAFETY: `inst_buf` has capacity 256 UTF-16 code units.
        let id = if unsafe {
            SetupDiGetDeviceInstanceIdW(
                dev_info,
                &raw const data,
                inst_buf.as_mut_ptr(),
                256,
                core::ptr::null_mut(),
            )
        } != 0
        {
            let end = inst_buf
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(inst_buf.len());
            let full = String::from_utf16_lossy(&inst_buf[..end]).to_uppercase();
            full.strip_prefix("DISPLAY\\").unwrap_or(&full).to_owned()
        } else {
            continue;
        };

        // SAFETY: `dev_info` and `data` are valid from `SetupDiEnumDeviceInfo`.
        let reg_key = unsafe {
            SetupDiOpenDevRegKey(
                dev_info,
                &raw const data,
                DICS_FLAG_GLOBAL,
                0,
                DIREG_DEV,
                KEY_READ,
            )
        };
        if !reg_key.is_null() && reg_key != INVALID_HANDLE_VALUE {
            let val_w = to_wide("EDID");
            let mut kind = 0u32;
            let mut edid_buf = vec![0u8; 512];
            let mut edid_len = u32::try_from(edid_buf.len()).unwrap_or(512);
            // SAFETY: `reg_key` is open; `edid_buf` is valid for `edid_len` bytes.
            if unsafe {
                RegQueryValueExW(
                    reg_key,
                    val_w.as_ptr(),
                    core::ptr::null(),
                    &raw mut kind,
                    edid_buf.as_mut_ptr(),
                    &raw mut edid_len,
                )
            } == 0
                && kind == REG_BINARY
            {
                edid_buf.truncate(edid_len as usize);
                if let Some(parsed) = parse_edid(&edid_buf) {
                    results.push((id, parsed));
                }
            }
            // SAFETY: `reg_key` was opened by `SetupDiOpenDevRegKey`.
            unsafe { RegCloseKey(reg_key) };
        }
    }

    // SAFETY: `dev_info` was returned by `SetupDiGetClassDevsW`.
    unsafe { SetupDiDestroyDeviceInfoList(dev_info) };
    results
}

#[cfg(windows)]
fn enumerate_display_adapters() -> Vec<String> {
    use windows_sys::Win32::Graphics::Gdi::{DISPLAY_DEVICEW, EnumDisplayDevicesW};

    let mut adapters = Vec::new();
    let mut idx = 0u32;
    loop {
        // SAFETY: `DISPLAY_DEVICEW` is a plain C struct safe to zero-initialize.
        let mut dev: DISPLAY_DEVICEW = unsafe { core::mem::zeroed() };
        dev.cb = u32::try_from(size_of::<DISPLAY_DEVICEW>()).unwrap_or(0);
        // SAFETY: `dev.cb` is set to the struct size.
        if unsafe { EnumDisplayDevicesW(core::ptr::null(), idx, &raw mut dev, 0) } == 0 {
            break;
        }
        idx += 1;
        let end = dev
            .DeviceString
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(dev.DeviceString.len());
        let name = String::from_utf16_lossy(&dev.DeviceString[..end]);
        if !name.is_empty() && !adapters.contains(&name) {
            adapters.push(name);
        }
    }
    adapters
}

#[cfg(windows)]
fn enum_subkeys(key: windows_sys::Win32::System::Registry::HKEY) -> Vec<String> {
    use windows_sys::Win32::System::Registry::RegEnumKeyExW;

    let mut names = Vec::new();
    let mut idx = 0u32;
    loop {
        let mut buf = [0u16; 256];
        let mut len = 256u32;
        // SAFETY: `key` is open; `buf` has capacity `len` UTF-16 code units.
        let rc = unsafe {
            RegEnumKeyExW(
                key,
                idx,
                buf.as_mut_ptr(),
                &raw mut len,
                core::ptr::null(),
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                core::ptr::null_mut(),
            )
        };
        if rc != 0 {
            break;
        }
        idx += 1;
        names.push(String::from_utf16_lossy(&buf[..len as usize]));
    }
    names
}

#[cfg(windows)]
fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(core::iter::once(0)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_edid_and_ascii_serial() {
        let mut edid = [0u8; 128];
        edid[0..8].copy_from_slice(&[0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00]);
        // Manufacturer "DEL": D=4, E=5, L=12 => (4<<10)|(5<<5)|12 = 0x10AC
        edid[8..10].copy_from_slice(&0x10ACu16.to_be_bytes());
        edid[10..12].copy_from_slice(&0xA123u16.to_le_bytes());
        edid[12..16].copy_from_slice(&0x1122_3344u32.to_le_bytes());
        edid[16] = 12;
        edid[17] = 34; // 1990 + 34 = 2024
        // Descriptor 0 @ offset 54: ASCII serial (tag 0xFF)
        edid[54 + 3] = 0xFF;
        edid[54 + 5..54 + 13].copy_from_slice(b"SN-98765");
        // Checksum byte
        let sum = edid[..127].iter().fold(0u8, |a, &b| a.wrapping_add(b));
        edid[127] = 0u8.wrapping_sub(sum);

        let parsed = parse_edid(&edid).expect("valid EDID");
        assert!(parsed.header_valid);
        assert!(parsed.checksum_valid);
        assert_eq!(parsed.manufacturer, "DEL");
        assert_eq!(parsed.product_code, 0xA123);
        assert_eq!(parsed.serial_number, 0x1122_3344);
        assert_eq!(parsed.year, 2024);
        assert_eq!(parsed.ascii_serial.as_deref(), Some("SN-98765"));
    }
}
