//! USB/HID peripheral enumeration and PCI device inventory via `SetupAPI`.

/// One enumerated PCI device parsed from its `PnP` hardware ID.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PciDeviceInfo {
    /// PCI Vendor ID (16-bit).
    pub vendor_id: u16,
    /// PCI Device ID (16-bit).
    pub device_id: u16,
    /// Raw `PnP` instance identifier.
    pub instance: String,
}

/// One enumerated USB or HID peripheral.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UsbHidInfo {
    /// USB Vendor ID.
    pub vendor_id: u16,
    /// USB Product ID.
    pub product_id: u16,
    /// Serial number (from instance ID or `HidD_GetSerialNumberString`).
    pub serial: String,
}

/// Collected peripheral and PCI bus HWID report.
#[derive(Clone, Debug, Default)]
pub struct PeripheralsReport {
    /// Error if device enumeration failed.
    pub error: Option<String>,
    /// Present PCI devices.
    pub pci_devices: Vec<PciDeviceInfo>,
    /// Present USB devices.
    pub usb_devices: Vec<UsbHidInfo>,
}

/// Parse `VEN_XXXX&DEV_YYYY` or `VID_XXXX&PID_YYYY` hex IDs from a `PnP`
/// instance ID.
#[must_use]
pub fn parse_hex_tag(text: &str, tag: &str) -> Option<u16> {
    let upper = text.to_uppercase();
    let idx = upper.find(tag)?;
    let rest = &upper[idx + tag.len()..];
    if rest.len() < 4 {
        return None;
    }
    u16::from_str_radix(&rest[..4], 16).ok()
}

/// Collect present PCI and USB devices via Windows `SetupAPI`.
#[must_use]
pub fn collect() -> PeripheralsReport {
    #[cfg(windows)]
    {
        collect_windows()
    }
    #[cfg(not(windows))]
    {
        PeripheralsReport {
            error: Some("nur unter Windows verfuegbar".to_owned()),
            ..Default::default()
        }
    }
}

#[cfg(windows)]
fn collect_windows() -> PeripheralsReport {
    let mut report = PeripheralsReport::default();

    for id in enum_present_pnp_prefix("PCI") {
        if let (Some(vendor_id), Some(device_id)) =
            (parse_hex_tag(&id, "VEN_"), parse_hex_tag(&id, "DEV_"))
        {
            report.pci_devices.push(PciDeviceInfo {
                vendor_id,
                device_id,
                instance: id,
            });
        }
    }

    for id in enum_present_pnp_prefix("USB") {
        if let (Some(vendor_id), Some(product_id)) =
            (parse_hex_tag(&id, "VID_"), parse_hex_tag(&id, "PID_"))
        {
            let serial = id
                .rsplit('\\')
                .next()
                .filter(|s| !s.contains('&'))
                .unwrap_or("")
                .to_owned();
            report.usb_devices.push(UsbHidInfo {
                vendor_id,
                product_id,
                serial,
            });
        }
    }

    report
}

#[cfg(windows)]
fn enum_present_pnp_prefix(enumerator: &str) -> Vec<String> {
    use windows_sys::{
        Win32::Devices::DeviceAndDriverInstallation::{
            DIGCF_ALLCLASSES, DIGCF_PRESENT, SP_DEVINFO_DATA, SetupDiDestroyDeviceInfoList,
            SetupDiEnumDeviceInfo, SetupDiGetClassDevsW, SetupDiGetDeviceInstanceIdW,
        },
        core::GUID,
    };

    let mut out = Vec::new();
    let enum_w: Vec<u16> = enumerator
        .encode_utf16()
        .chain(core::iter::once(0))
        .collect();
    // SAFETY: `enum_w` is a NUL-terminated UTF-16 enumerator name.
    let dev_info = unsafe {
        SetupDiGetClassDevsW(
            core::ptr::null(),
            enum_w.as_ptr(),
            core::ptr::null_mut(),
            DIGCF_PRESENT | DIGCF_ALLCLASSES,
        )
    };
    if dev_info == -1 {
        return out;
    }

    let mut idx = 0u32;
    loop {
        let mut data = SP_DEVINFO_DATA {
            cbSize: u32::try_from(size_of::<SP_DEVINFO_DATA>()).unwrap_or(0),
            ClassGuid: GUID::from_u128(0),
            DevInst: 0,
            Reserved: 0,
        };
        // SAFETY: `dev_info` is valid and `data.cbSize` is initialized.
        if unsafe { SetupDiEnumDeviceInfo(dev_info, idx, &raw mut data) } == 0 {
            break;
        }
        idx += 1;

        let mut buf = [0u16; 256];
        // SAFETY: `buf` has capacity 256 UTF-16 code units.
        if unsafe {
            SetupDiGetDeviceInstanceIdW(
                dev_info,
                &raw const data,
                buf.as_mut_ptr(),
                256,
                core::ptr::null_mut(),
            )
        } != 0
        {
            let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
            out.push(String::from_utf16_lossy(&buf[..end]));
        }
    }

    // SAFETY: `dev_info` was returned by `SetupDiGetClassDevsW`.
    unsafe { SetupDiDestroyDeviceInfoList(dev_info) };
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_pci_and_usb_ids() {
        let pci = "PCI\\VEN_10DE&DEV_2684&SUBSYS_123410DE&REV_A1\\4&1234";
        assert_eq!(parse_hex_tag(pci, "VEN_"), Some(0x10DE));
        assert_eq!(parse_hex_tag(pci, "DEV_"), Some(0x2684));

        let usb = "USB\\VID_046D&PID_C547\\ABCDEF123456";
        assert_eq!(parse_hex_tag(usb, "VID_"), Some(0x046D));
        assert_eq!(parse_hex_tag(usb, "PID_"), Some(0xC547));
    }
}
