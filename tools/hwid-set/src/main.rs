//! Writes fixed Windows registry identity values under elevation.
//!
//! Sets `MachineGuid`, `ProductId`, `InstallDate` and `InstallTime` to the
//! values given on the command line, where Windows itself stores them:
//! `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid` and
//! `HKLM\SOFTWARE\Microsoft\Windows
//! NT\CurrentVersion\{ProductId,InstallDate,InstallTime}`. Writing `HKLM`
//! requires elevation, so the tool fails with a clear message when it is not
//! elevated. It never touches any other key.

#[cfg(windows)]
use anyhow::Context;
use anyhow::{Result, bail};
#[cfg(windows)]
use clap::Parser;

/// Command-line options for `hwid-set`.
#[cfg(windows)]
#[derive(Debug, Parser)]
#[command(
    name = "hwid-set",
    about = "Setzt feste Windows-Identitaets-Werte (MachineGuid, ProductId, InstallDate, InstallTime) in der Registry"
)]
struct Args {
    /// Neue `MachineGuid` im GUID-Format 8-4-4-4-12.
    #[arg(long, value_name = "GUID")]
    machine_guid: Option<String>,

    /// Neue `ProductId`, z. B. "00330-10000-00001".
    #[arg(long, value_name = "TEXT")]
    product_id: Option<String>,

    /// Neuer `InstallDate`-Wert in Sekunden seit 1970 (Unix-Zeit).
    #[arg(long, value_name = "SEKUNDEN")]
    install_date: Option<u32>,

    /// Neuer `InstallTime`-Wert als rohes FILETIME: 100-Nanosekunden-Ticks
    /// seit 1601-01-01 UTC, wie er in der Registry steht (`REG_QWORD`).
    #[arg(long, value_name = "FILETIME")]
    install_time: Option<u64>,
}

fn main() -> Result<()> {
    #[cfg(windows)]
    {
        set_identity_values(&Args::parse())
    }
    #[cfg(not(windows))]
    {
        bail!("hwid-set schreibt nur die Windows-Registry")
    }
}

#[cfg(windows)]
const CRYPTOGRAPHY: &str = "SOFTWARE\\Microsoft\\Cryptography";
#[cfg(windows)]
const CURRENT_VERSION: &str = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion";

#[cfg(windows)]
fn set_identity_values(args: &Args) -> Result<()> {
    if args.machine_guid.is_none()
        && args.product_id.is_none()
        && args.install_date.is_none()
        && args.install_time.is_none()
    {
        bail!(
            "mindestens einen Wert angeben: \
             --machine-guid, --product-id, --install-date, --install-time"
        );
    }

    if let Some(guid) = &args.machine_guid {
        validate_guid(guid)?;
        set_string(CRYPTOGRAPHY, "MachineGuid", guid)?;
        println!("MachineGuid gesetzt");
    }
    if let Some(product_id) = &args.product_id {
        set_string(CURRENT_VERSION, "ProductId", product_id)?;
        println!("ProductId gesetzt");
    }
    if let Some(install_date) = args.install_date {
        set_dword(CURRENT_VERSION, "InstallDate", install_date)?;
        println!("InstallDate gesetzt");
    }
    if let Some(install_time) = args.install_time {
        set_qword(CURRENT_VERSION, "InstallTime", install_time)?;
        println!("InstallTime gesetzt");
    }

    Ok(())
}

/// Rejects a value that is not shaped like a GUID: a malformed `MachineGuid`
/// is exactly what identity checks look for, so the tool refuses to write one.
#[cfg(windows)]
fn validate_guid(value: &str) -> Result<()> {
    const GROUP_LEN: [usize; 5] = [8, 4, 4, 4, 12];
    let parts: Vec<&str> = value.split('-').collect();
    let shaped = parts.len() == GROUP_LEN.len()
        && parts
            .iter()
            .zip(GROUP_LEN)
            .all(|(part, len)| part.len() == len && part.chars().all(|c| c.is_ascii_hexdigit()));
    if shaped {
        Ok(())
    } else {
        bail!("MachineGuid muss im Format 8-4-4-4-12 mit Hexadezimalzeichen sein")
    }
}

#[cfg(windows)]
fn set_string(subkey: &str, value_name: &str, value: &str) -> Result<()> {
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_LOCAL_MACHINE, KEY_SET_VALUE, KEY_WOW64_64KEY, REG_SZ, RegCloseKey,
        RegOpenKeyExW, RegSetValueExW,
    };

    let sub_w = to_wide(subkey);
    let val_w = to_wide(value_name);
    let data_w = to_wide(value);
    let mut key: HKEY = core::ptr::null_mut();
    // SAFETY: `sub_w` is NUL-terminated UTF-16 and `key` is a valid out-pointer.
    let rc = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            sub_w.as_ptr(),
            0,
            KEY_SET_VALUE | KEY_WOW64_64KEY,
            &raw mut key,
        )
    };
    check_rc(rc, subkey)?;

    let data_bytes = u32::try_from(data_w.len()).context("Registry-Wert zu lang")? * 2;
    // SAFETY: `key` is open; `data_w` is NUL-terminated UTF-16 and valid for
    // `data_bytes` bytes, the size Windows stores for `REG_SZ`.
    let rc = unsafe {
        RegSetValueExW(
            key,
            val_w.as_ptr(),
            0,
            REG_SZ,
            data_w.as_ptr().cast(),
            data_bytes,
        )
    };
    // SAFETY: `key` was opened by `RegOpenKeyExW`.
    unsafe { RegCloseKey(key) };
    check_rc(rc, subkey)
}

#[cfg(windows)]
fn set_dword(subkey: &str, value_name: &str, mut value: u32) -> Result<()> {
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_LOCAL_MACHINE, KEY_SET_VALUE, KEY_WOW64_64KEY, REG_DWORD, RegCloseKey,
        RegOpenKeyExW, RegSetValueExW,
    };

    let sub_w = to_wide(subkey);
    let val_w = to_wide(value_name);
    let mut key: HKEY = core::ptr::null_mut();
    // SAFETY: `sub_w` is NUL-terminated UTF-16 and `key` is a valid out-pointer.
    let rc = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            sub_w.as_ptr(),
            0,
            KEY_SET_VALUE | KEY_WOW64_64KEY,
            &raw mut key,
        )
    };
    check_rc(rc, subkey)?;

    // SAFETY: `key` is open; `value` is a 4-byte aligned buffer.
    let rc = unsafe {
        RegSetValueExW(
            key,
            val_w.as_ptr(),
            0,
            REG_DWORD,
            (&raw mut value).cast(),
            4,
        )
    };
    // SAFETY: `key` was opened by `RegOpenKeyExW`.
    unsafe { RegCloseKey(key) };
    check_rc(rc, subkey)
}

#[cfg(windows)]
fn set_qword(subkey: &str, value_name: &str, mut value: u64) -> Result<()> {
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_LOCAL_MACHINE, KEY_SET_VALUE, KEY_WOW64_64KEY, REG_QWORD, RegCloseKey,
        RegOpenKeyExW, RegSetValueExW,
    };

    let sub_w = to_wide(subkey);
    let val_w = to_wide(value_name);
    let mut key: HKEY = core::ptr::null_mut();
    // SAFETY: `sub_w` is NUL-terminated UTF-16 and `key` is a valid out-pointer.
    let rc = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            sub_w.as_ptr(),
            0,
            KEY_SET_VALUE | KEY_WOW64_64KEY,
            &raw mut key,
        )
    };
    check_rc(rc, subkey)?;

    // SAFETY: `key` is open; `value` is an 8-byte aligned buffer.
    let rc = unsafe {
        RegSetValueExW(
            key,
            val_w.as_ptr(),
            0,
            REG_QWORD,
            (&raw mut value).cast(),
            8,
        )
    };
    // SAFETY: `key` was opened by `RegOpenKeyExW`.
    unsafe { RegCloseKey(key) };
    check_rc(rc, subkey)
}

#[cfg(windows)]
fn check_rc(rc: u32, subkey: &str) -> Result<()> {
    use windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED;

    match rc {
        0 => Ok(()),
        ERROR_ACCESS_DENIED => bail!(
            "Zugriff verweigert auf HKLM\\{subkey}: \
             hwid-set muss als Administrator laufen"
        ),
        other => bail!("Registry-Schreiben auf HKLM\\{subkey} schlug fehl (Fehler {other})"),
    }
}

#[cfg(windows)]
fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(core::iter::once(0)).collect()
}

#[cfg(test)]
#[cfg(windows)]
mod tests {
    use super::validate_guid;

    #[test]
    fn accepts_a_well_formed_guid() {
        assert!(validate_guid("d18c4e2f-9a3b-4c5d-8e6f-0123456789ab").is_ok());
        assert!(validate_guid("00000000-0000-0000-0000-000000000000").is_ok());
    }

    #[test]
    fn rejects_malformed_guids() {
        assert!(validate_guid("").is_err());
        assert!(validate_guid("d18c4e2f9a3b4c5d8e6f0123456789ab").is_err());
        assert!(validate_guid("d18c4e2f-9a3b-4c5d-8e6f-0123456789").is_err());
        assert!(validate_guid("d18c4e2f-9a3b-4c5d-8e6f-0123456789abc").is_err());
        assert!(validate_guid("d18c4e2z-9a3b-4c5d-8e6f-0123456789ab").is_err());
        assert!(validate_guid("D18C4E2F-9A3B-4C5D-8E6F-0123456789AB").is_ok());
    }
}
