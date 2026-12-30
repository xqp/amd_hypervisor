//! Fixed Windows registry HWID, firmware-mirror, and security-policy readers.

/// Collected registry HWID and security-policy values.
#[derive(Clone, Debug, Default)]
pub struct RegistryReport {
    /// `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid`.
    pub machine_guid: Option<String>,
    /// `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProductId`.
    pub product_id: Option<String>,
    /// `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\InstallDate`.
    pub install_date: Option<u32>,
    /// `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\InstallTime`.
    pub install_time: Option<u64>,
    /// `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\CurrentBuildNumber`.
    pub current_build: Option<String>,
    /// `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\DisplayVersion`.
    pub display_version: Option<String>,
    /// `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\EditionID`.
    pub edition_id: Option<String>,
    /// `HKLM\SYSTEM\CurrentControlSet\Control\ComputerName\ActiveComputerName\
    /// ComputerName`.
    pub computer_name: Option<String>,
    /// `HKLM\HARDWARE\DESCRIPTION\System\BIOS\BIOSVendor`.
    pub bios_vendor: Option<String>,
    /// `HKLM\HARDWARE\DESCRIPTION\System\BIOS\BIOSVersion`.
    pub bios_version: Option<String>,
    /// `HKLM\HARDWARE\DESCRIPTION\System\BIOS\SystemManufacturer`.
    pub system_manufacturer: Option<String>,
    /// `HKLM\HARDWARE\DESCRIPTION\System\BIOS\SystemProductName`.
    pub system_product: Option<String>,
    /// `HKLM\HARDWARE\DESCRIPTION\System\BIOS\BaseBoardManufacturer`.
    pub baseboard_manufacturer: Option<String>,
    /// `HKLM\HARDWARE\DESCRIPTION\System\BIOS\BaseBoardProduct`.
    pub baseboard_product: Option<String>,
    /// `HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\0\
    /// ProcessorNameString`.
    pub processor_name: Option<String>,
    /// `HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard\
    /// EnableVirtualizationBasedSecurity`.
    pub vbs_policy: Option<u32>,
    /// `HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\
    /// HypervisorEnforcedCodeIntegrity\Enabled`.
    pub hvci_policy: Option<u32>,
    /// `HKLM\SYSTEM\CurrentControlSet\Control\Lsa\LsaCfgFlags`.
    pub lsa_cfg_flags: Option<u32>,
    /// `HKLM\SYSTEM\CurrentControlSet\Control\CI\Config\
    /// VulnerableDriverBlocklistEnable`.
    pub vulnerable_driver_blocklist: Option<u32>,
    /// `HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\Option\OptionValue`.
    pub safe_boot_option: Option<u32>,
    /// BCD `16000049` (`testsigning`) under `{bootmgr}`/`{globalsettings}`.
    pub bcd_testsigning: Option<bool>,
    /// BCD `16000048` (`nointegritychecks`).
    pub bcd_nointegritychecks: Option<bool>,
    /// BCD `16000045` (`debug`).
    pub bcd_debug: Option<bool>,
    /// BCD `26000090` (`bootlog`).
    pub bcd_bootlog: Option<bool>,
    /// BCD `250000C0` (`hypervisorlaunchtype`: `0` = Off, `1` = Auto).
    pub bcd_hypervisor_launch: Option<u8>,
}

/// Read fixed Windows HWID and security-policy registry values.
#[must_use]
pub fn collect() -> RegistryReport {
    #[cfg(windows)]
    {
        collect_windows()
    }
    #[cfg(not(windows))]
    {
        RegistryReport::default()
    }
}

#[cfg(windows)]
fn collect_windows() -> RegistryReport {
    const CRYPTO: &str = "SOFTWARE\\Microsoft\\Cryptography";
    const CURVER: &str = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion";
    const BIOS: &str = "HARDWARE\\DESCRIPTION\\System\\BIOS";
    const CPU0: &str = "HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0";
    const COMPNAME: &str = "SYSTEM\\CurrentControlSet\\Control\\ComputerName\\ActiveComputerName";
    const DEVGUARD: &str = "SYSTEM\\CurrentControlSet\\Control\\DeviceGuard";
    const HVCI_SCENARIO: &str = "SYSTEM\\CurrentControlSet\\Control\\DeviceGuard\\Scenarios\\HypervisorEnforcedCodeIntegrity";
    const LSA: &str = "SYSTEM\\CurrentControlSet\\Control\\Lsa";
    const CI_CFG: &str = "SYSTEM\\CurrentControlSet\\Control\\CI\\Config";
    const SAFEBOOT: &str = "SYSTEM\\CurrentControlSet\\Control\\SafeBoot\\Option";
    const BCD_BOOTMGR: &str =
        "BCD00000000\\Objects\\{9dea862c-5cdd-4e70-acc1-f32b344d4795}\\Elements";

    RegistryReport {
        machine_guid: reg_string(CRYPTO, "MachineGuid"),
        product_id: reg_string(CURVER, "ProductId"),
        install_date: reg_dword(CURVER, "InstallDate"),
        install_time: reg_qword(CURVER, "InstallTime"),
        current_build: reg_string(CURVER, "CurrentBuildNumber"),
        display_version: reg_string(CURVER, "DisplayVersion"),
        edition_id: reg_string(CURVER, "EditionID"),
        computer_name: reg_string(COMPNAME, "ComputerName"),
        bios_vendor: reg_string(BIOS, "BIOSVendor"),
        bios_version: reg_string(BIOS, "BIOSVersion"),
        system_manufacturer: reg_string(BIOS, "SystemManufacturer"),
        system_product: reg_string(BIOS, "SystemProductName"),
        baseboard_manufacturer: reg_string(BIOS, "BaseBoardManufacturer"),
        baseboard_product: reg_string(BIOS, "BaseBoardProduct"),
        processor_name: reg_string(CPU0, "ProcessorNameString"),
        vbs_policy: reg_dword(DEVGUARD, "EnableVirtualizationBasedSecurity"),
        hvci_policy: reg_dword(HVCI_SCENARIO, "Enabled")
            .or_else(|| reg_dword(DEVGUARD, "HypervisorEnforcedCodeIntegrity")),
        lsa_cfg_flags: reg_dword(LSA, "LsaCfgFlags"),
        vulnerable_driver_blocklist: reg_dword(CI_CFG, "VulnerableDriverBlocklistEnable"),
        safe_boot_option: reg_dword(SAFEBOOT, "OptionValue"),
        bcd_testsigning: reg_bcd_byte(BCD_BOOTMGR, "16000049").map(|b| b != 0),
        bcd_nointegritychecks: reg_bcd_byte(BCD_BOOTMGR, "16000048").map(|b| b != 0),
        bcd_debug: reg_bcd_byte(BCD_BOOTMGR, "16000045").map(|b| b != 0),
        bcd_bootlog: reg_bcd_byte(BCD_BOOTMGR, "26000090").map(|b| b != 0),
        bcd_hypervisor_launch: reg_bcd_byte(BCD_BOOTMGR, "250000C0"),
    }
}

#[cfg(windows)]
fn reg_string(subkey: &str, value_name: &str) -> Option<String> {
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY, REG_EXPAND_SZ, REG_SZ, RegCloseKey,
        RegOpenKeyExW, RegQueryValueExW,
    };

    let sub_w = to_wide(subkey);
    let val_w = to_wide(value_name);
    let mut key: HKEY = core::ptr::null_mut();
    // SAFETY: `sub_w` is NUL-terminated UTF-16 and `key` is a valid out-pointer.
    if unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            sub_w.as_ptr(),
            0,
            KEY_READ | KEY_WOW64_64KEY,
            &raw mut key,
        )
    } != 0
    {
        return None;
    }

    let mut kind = 0u32;
    let mut buf = [0u16; 256];
    let mut byte_len = u32::try_from(size_of_val(&buf)).unwrap_or(512);
    // SAFETY: `key` is open; `buf` is valid for `byte_len` bytes.
    let rc = unsafe {
        RegQueryValueExW(
            key,
            val_w.as_ptr(),
            core::ptr::null(),
            &raw mut kind,
            buf.as_mut_ptr().cast(),
            &raw mut byte_len,
        )
    };
    // SAFETY: `key` was opened by `RegOpenKeyExW`.
    unsafe { RegCloseKey(key) };

    if rc != 0 || (kind != REG_SZ && kind != REG_EXPAND_SZ) {
        return None;
    }
    let units = (byte_len as usize) / 2;
    let slice = &buf[..units.min(buf.len())];
    let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    Some(String::from_utf16_lossy(&slice[..end]).trim().to_owned())
}

#[cfg(windows)]
fn reg_dword(subkey: &str, value_name: &str) -> Option<u32> {
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY, REG_DWORD, RegCloseKey, RegOpenKeyExW,
        RegQueryValueExW,
    };

    let sub_w = to_wide(subkey);
    let val_w = to_wide(value_name);
    let mut key: HKEY = core::ptr::null_mut();
    // SAFETY: `sub_w` is NUL-terminated UTF-16 and `key` is a valid out-pointer.
    if unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            sub_w.as_ptr(),
            0,
            KEY_READ | KEY_WOW64_64KEY,
            &raw mut key,
        )
    } != 0
    {
        return None;
    }

    let mut kind = 0u32;
    let mut val = 0u32;
    let mut byte_len = 4u32;
    // SAFETY: `key` is open; `val` is a 4-byte aligned buffer.
    let rc = unsafe {
        RegQueryValueExW(
            key,
            val_w.as_ptr(),
            core::ptr::null(),
            &raw mut kind,
            (&raw mut val).cast(),
            &raw mut byte_len,
        )
    };
    // SAFETY: `key` was opened by `RegOpenKeyExW`.
    unsafe { RegCloseKey(key) };

    if rc == 0 && kind == REG_DWORD && byte_len == 4 {
        Some(val)
    } else {
        None
    }
}

#[cfg(windows)]
fn reg_qword(subkey: &str, value_name: &str) -> Option<u64> {
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY, REG_QWORD, RegCloseKey, RegOpenKeyExW,
        RegQueryValueExW,
    };

    let sub_w = to_wide(subkey);
    let val_w = to_wide(value_name);
    let mut key: HKEY = core::ptr::null_mut();
    // SAFETY: `sub_w` is NUL-terminated UTF-16 and `key` is a valid out-pointer.
    if unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            sub_w.as_ptr(),
            0,
            KEY_READ | KEY_WOW64_64KEY,
            &raw mut key,
        )
    } != 0
    {
        return None;
    }

    let mut kind = 0u32;
    let mut val = 0u64;
    let mut byte_len = 8u32;
    // SAFETY: `key` is open; `val` is an 8-byte aligned buffer.
    let rc = unsafe {
        RegQueryValueExW(
            key,
            val_w.as_ptr(),
            core::ptr::null(),
            &raw mut kind,
            (&raw mut val).cast(),
            &raw mut byte_len,
        )
    };
    // SAFETY: `key` was opened by `RegOpenKeyExW`.
    unsafe { RegCloseKey(key) };

    if rc == 0 && kind == REG_QWORD && byte_len == 8 {
        Some(val)
    } else {
        None
    }
}

#[cfg(windows)]
fn reg_bcd_byte(elements_root: &str, element_id: &str) -> Option<u8> {
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY, RegCloseKey, RegOpenKeyExW,
        RegQueryValueExW,
    };

    let sub = format!("{elements_root}\\{element_id}");
    let sub_w = to_wide(&sub);
    let val_w = to_wide("Element");
    let mut key: HKEY = core::ptr::null_mut();
    // SAFETY: `sub_w` is NUL-terminated UTF-16 and `key` is a valid out-pointer.
    if unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            sub_w.as_ptr(),
            0,
            KEY_READ | KEY_WOW64_64KEY,
            &raw mut key,
        )
    } != 0
    {
        return None;
    }

    let mut kind = 0u32;
    let mut buf = [0u8; 16];
    let mut byte_len = u32::try_from(buf.len()).unwrap_or(16);
    // SAFETY: `key` is open and `buf` is valid for `byte_len` bytes.
    let rc = unsafe {
        RegQueryValueExW(
            key,
            val_w.as_ptr(),
            core::ptr::null(),
            &raw mut kind,
            buf.as_mut_ptr(),
            &raw mut byte_len,
        )
    };
    // SAFETY: `key` was opened by `RegOpenKeyExW`.
    unsafe { RegCloseKey(key) };

    (rc == 0 && byte_len >= 1).then_some(buf[0])
}

#[cfg(windows)]
fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(core::iter::once(0)).collect()
}
