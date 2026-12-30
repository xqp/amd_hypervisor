//! UEFI Secure Boot variable reader (`PK`, `KEK`, `db`, `dbx`, `dbt`, `dbr`,
//! `MokList`, `SbatLevel`, and mode flags).

use crate::report::sha256_hex;

/// Signature type decoded from `EFI_SIGNATURE_LIST.SignatureType`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EfiSigKind {
    /// `EFI_CERT_SHA256_GUID` (`C1C41626-504C-4092-ACA9-41F936934328`).
    Sha256,
    /// `EFI_CERT_RSA2048_GUID` (`3C5766E8-269C-4E34-AA14-ED776E85B3B6`).
    Rsa2048,
    /// `EFI_CERT_X509_GUID` (`A5C059A1-94E4-4AA7-87B5-AB155C2BF072`).
    X509,
    /// `EFI_CERT_SHA1_GUID` (`826CA512-CF10-4AC9-B187-BE01496631BD`).
    Sha1,
    /// `EFI_CERT_X509_SHA256_GUID` (`3BD2A492-96C0-4079-B420-FCF98EF103ED`).
    X509Sha256,
    /// `EFI_CERT_X509_SHA384_GUID` (`7076876E-80C2-4EE6-AAD2-28B349A6865B`).
    X509Sha384,
    /// `EFI_CERT_X509_SHA512_GUID` (`446DBF63-2502-4CDA-BCFA-2465D2B0FE9D`).
    X509Sha512,
    /// Unrecognized `SignatureType` GUID.
    Other(String),
}

/// One parsed `EFI_SIGNATURE_DATA` entry inside an `EFI_SIGNATURE_LIST`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EfiSigEntry {
    /// Signature type from the enclosing `EFI_SIGNATURE_LIST`.
    pub kind: EfiSigKind,
    /// 16-byte `SignatureOwner` GUID formatted as `8-4-4-4-12`.
    pub owner_guid: String,
    /// SHA-256 hex digest of `SignatureData`.
    pub data_sha256: String,
    /// Extracted X.509 Subject Common Name (CN), when `kind == X509`.
    pub x509_subject_cn: Option<String>,
    /// Friendly name if the X.509 DER SHA-256 matches a canonical Microsoft
    /// Secure Boot certificate pin.
    pub pinned_microsoft: Option<&'static str>,
    /// Length of `SignatureData` in bytes.
    pub data_len: usize,
}

/// Parsed contents of a UEFI signature database (`PK`, `KEK`, `db`, `dbx`, …).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EfiSigDb {
    /// UEFI variable name.
    pub name: String,
    /// Decoded `EFI_SIGNATURE_DATA` entries in order.
    pub entries: Vec<EfiSigEntry>,
    /// Unparsed trailing bytes if a list header was truncated or invalid.
    pub malformed_tail: usize,
}

/// Collected UEFI Secure Boot state and key database hashes.
#[derive(Clone, Debug, Default)]
pub struct UefiReport {
    /// Error if UEFI variables could not be queried (e.g. legacy BIOS or
    /// missing privilege).
    pub error: Option<String>,
    /// `SecureBoot` variable value (`1` = enabled).
    pub secure_boot: Option<bool>,
    /// `SetupMode` variable value (`1` = setup mode active).
    pub setup_mode: Option<bool>,
    /// `AuditMode` variable value.
    pub audit_mode: Option<bool>,
    /// `DeployedMode` variable value.
    pub deployed_mode: Option<bool>,
    /// `CustomMode` variable value.
    pub custom_mode: Option<bool>,
    /// SHA-256 hashes of populated Secure Boot key/signature databases.
    pub var_hashes: Vec<(String, usize, String)>,
    /// Parsed `EFI_SIGNATURE_LIST` databases for `PK`, `KEK`, `db`, `dbx`,
    /// `dbt`, `dbr`, and `MokList`.
    pub sig_dbs: Vec<EfiSigDb>,
}

/// Read UEFI Secure Boot variables via `GetFirmwareEnvironmentVariableW`.
#[must_use]
pub fn collect() -> UefiReport {
    #[cfg(windows)]
    {
        collect_windows()
    }
    #[cfg(not(windows))]
    {
        UefiReport {
            error: Some("nur unter Windows verfuegbar".to_owned()),
            ..Default::default()
        }
    }
}

#[cfg(windows)]
fn collect_windows() -> UefiReport {
    const EFI_GLOBAL_GUID: &str = "{8BE4DF61-93CA-11D2-AA0D-00E098032B8C}";
    const EFI_IMAGE_SEC_DB_GUID: &str = "{D719B2CB-3D3A-4596-A3BC-DAD00E67656F}";
    const SHIM_LOCK_GUID: &str = "{605DAB50-E046-4300-ABB6-3DD810DD8B23}";

    let mut report = UefiReport::default();
    if let Err(err) = enable_system_environment_privilege() {
        report.error = Some(err);
        return report;
    }

    report.secure_boot = read_efi_bool("SecureBoot", EFI_GLOBAL_GUID);
    report.setup_mode = read_efi_bool("SetupMode", EFI_GLOBAL_GUID);
    report.audit_mode = read_efi_bool("AuditMode", EFI_GLOBAL_GUID);
    report.deployed_mode = read_efi_bool("DeployedMode", EFI_GLOBAL_GUID);
    report.custom_mode = read_efi_bool("CustomMode", EFI_GLOBAL_GUID);

    let key_vars = [
        ("PK", EFI_GLOBAL_GUID),
        ("KEK", EFI_GLOBAL_GUID),
        ("db", EFI_IMAGE_SEC_DB_GUID),
        ("dbx", EFI_IMAGE_SEC_DB_GUID),
        ("dbt", EFI_IMAGE_SEC_DB_GUID),
        ("dbr", EFI_IMAGE_SEC_DB_GUID),
        ("MokList", SHIM_LOCK_GUID),
        ("SbatLevel", SHIM_LOCK_GUID),
    ];

    for (name, guid) in key_vars {
        if let Some(bytes) = read_efi_var(name, guid)
            && !bytes.is_empty()
        {
            report
                .var_hashes
                .push((name.to_owned(), bytes.len(), sha256_hex(&bytes)));
            if name != "SbatLevel" {
                report.sig_dbs.push(parse_signature_database(name, &bytes));
            }
        }
    }

    if report.secure_boot.is_none() && report.var_hashes.is_empty() {
        report.error = Some(
            "UEFI-Variablen nicht lesbar (Admin-Rechte oder UEFI-Boot erforderlich)".to_owned(),
        );
    }

    report
}

#[cfg(windows)]
fn read_efi_bool(name: &str, guid: &str) -> Option<bool> {
    read_efi_var(name, guid).and_then(|b| b.first().map(|&v| v != 0))
}

#[cfg(windows)]
fn read_efi_var(name: &str, guid: &str) -> Option<Vec<u8>> {
    use windows_sys::Win32::{
        Foundation::{ERROR_INSUFFICIENT_BUFFER, GetLastError},
        System::WindowsProgramming::GetFirmwareEnvironmentVariableW,
    };

    let name_w = to_wide(name);
    let guid_w = to_wide(guid);
    let mut size = 4096usize;

    for _ in 0..4 {
        let mut buf = vec![0u8; size];
        let buf_len = u32::try_from(buf.len()).ok()?;
        // SAFETY: `name_w` and `guid_w` are NUL-terminated UTF-16 strings; `buf` is
        // valid for `buf_len` bytes.
        let got = unsafe {
            GetFirmwareEnvironmentVariableW(
                name_w.as_ptr(),
                guid_w.as_ptr(),
                buf.as_mut_ptr().cast(),
                buf_len,
            )
        };
        if got > 0 {
            buf.truncate(got as usize);
            return Some(buf);
        }
        // SAFETY: `GetLastError` is thread-local and always safe to call.
        if unsafe { GetLastError() } == ERROR_INSUFFICIENT_BUFFER {
            size *= 4;
            continue;
        }
        return None;
    }
    None
}

#[cfg(windows)]
fn enable_system_environment_privilege() -> Result<(), String> {
    use windows_sys::Win32::{
        Foundation::{CloseHandle, ERROR_SUCCESS, GetLastError, HANDLE, LUID},
        Security::{
            AdjustTokenPrivileges, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW,
            SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
        },
        System::Threading::{GetCurrentProcess, OpenProcessToken},
    };

    let mut token: HANDLE = core::ptr::null_mut();
    // SAFETY: `GetCurrentProcess` returns a pseudo-handle; `token` is a valid
    // out-pointer.
    if unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &raw mut token,
        )
    } == 0
    {
        return Err("OpenProcessToken fehlgeschlagen".to_owned());
    }

    let priv_name = to_wide("SeSystemEnvironmentPrivilege");
    let mut luid = LUID {
        LowPart: 0,
        HighPart: 0,
    };
    // SAFETY: `priv_name` is NUL-terminated UTF-16 and `luid` is a valid
    // out-pointer.
    let ok = unsafe { LookupPrivilegeValueW(core::ptr::null(), priv_name.as_ptr(), &raw mut luid) };
    if ok == 0 {
        // SAFETY: `token` is an open handle from `OpenProcessToken`.
        unsafe { CloseHandle(token) };
        return Err(
            "LookupPrivilegeValueW(SeSystemEnvironmentPrivilege) fehlgeschlagen".to_owned(),
        );
    }

    let tp = TOKEN_PRIVILEGES {
        PrivilegeCount: 1,
        Privileges: [LUID_AND_ATTRIBUTES {
            Luid: luid,
            Attributes: SE_PRIVILEGE_ENABLED,
        }],
    };
    let tp_size = u32::try_from(size_of::<TOKEN_PRIVILEGES>()).unwrap_or(0);
    // SAFETY: `token` is open with `TOKEN_ADJUST_PRIVILEGES`; `tp` is properly
    // initialized.
    let adj = unsafe {
        AdjustTokenPrivileges(
            token,
            0,
            &raw const tp,
            tp_size,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        )
    };
    // SAFETY: `GetLastError` is always safe to call; `token` is closed immediately
    // after.
    let err = unsafe { GetLastError() };
    // SAFETY: `token` is a valid open handle.
    unsafe { CloseHandle(token) };

    if adj == 0 || err != ERROR_SUCCESS {
        return Err(
            "SeSystemEnvironmentPrivilege nicht verfuegbar (als Administrator ausfuehren)"
                .to_owned(),
        );
    }
    Ok(())
}

#[cfg(windows)]
fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(core::iter::once(0)).collect()
}

/// Parse a concatenated sequence of UEFI `EFI_SIGNATURE_LIST` /
/// `EFI_SIGNATURE_DATA` records (UEFI 2.10 §32.4.1 / §32.5.3).
#[must_use]
pub fn parse_signature_database(name: &str, bytes: &[u8]) -> EfiSigDb {
    const HEADER_LEN: usize = 28;
    const OWNER_LEN: usize = 16;

    let mut db = EfiSigDb {
        name: name.to_owned(),
        entries: Vec::new(),
        malformed_tail: 0,
    };
    let mut off = 0usize;

    while off < bytes.len() {
        if off + HEADER_LEN > bytes.len() {
            db.malformed_tail = bytes.len() - off;
            break;
        }
        let type_guid = format_uefi_guid(&bytes[off..off + 16]);
        let list_size = u32::from_le_bytes([
            bytes[off + 16],
            bytes[off + 17],
            bytes[off + 18],
            bytes[off + 19],
        ]) as usize;
        let header_size = u32::from_le_bytes([
            bytes[off + 20],
            bytes[off + 21],
            bytes[off + 22],
            bytes[off + 23],
        ]) as usize;
        let sig_size = u32::from_le_bytes([
            bytes[off + 24],
            bytes[off + 25],
            bytes[off + 26],
            bytes[off + 27],
        ]) as usize;

        if list_size < HEADER_LEN
            || off + list_size > bytes.len()
            || HEADER_LEN.saturating_add(header_size) > list_size
            || sig_size <= OWNER_LEN
        {
            db.malformed_tail = bytes.len() - off;
            break;
        }

        let kind = classify_sig_type(&type_guid);
        let list_end = off + list_size;
        let mut cursor = off + HEADER_LEN + header_size;

        while cursor + sig_size <= list_end {
            let owner_guid = format_uefi_guid(&bytes[cursor..cursor + OWNER_LEN]);
            let data = &bytes[cursor + OWNER_LEN..cursor + sig_size];
            let x509_subject_cn = if kind == EfiSigKind::X509 {
                extract_x509_subject_cn(data)
            } else {
                None
            };
            let data_sha256 = sha256_hex(data);
            let pinned_microsoft = if kind == EfiSigKind::X509 {
                lookup_pinned_microsoft_cert(&data_sha256)
            } else {
                None
            };
            db.entries.push(EfiSigEntry {
                kind: kind.clone(),
                owner_guid,
                data_sha256,
                x509_subject_cn,
                pinned_microsoft,
                data_len: data.len(),
            });
            cursor += sig_size;
        }

        off = list_end;
    }

    db
}

/// Match a lowercase SHA-256 hex digest of X.509 DER bytes against the
/// canonical Microsoft Secure Boot certificate pins (`KEK CA 2011`,
/// `Windows Production PCA 2011`, `UEFI CA 2011`).
#[must_use]
pub fn lookup_pinned_microsoft_cert(sha256_lower: &str) -> Option<&'static str> {
    match sha256_lower {
        "474e1855996a572d1a6aa269847659befec397c9d30618cb5c7a49b539dfe6fb" => {
            Some("Microsoft Corporation KEK CA 2011")
        }
        "e8a7c088b946c87e3385369bfffe960e67c96f35c8c116b3cb07d93640caab52" => {
            Some("Microsoft Windows Production PCA 2011")
        }
        "46def63b5ce61cf8ba0de2e6639c1019d0ed14f3324be3b016e6c96f3f16e183" => {
            Some("Microsoft Corporation UEFI CA 2011")
        }
        _ => None,
    }
}

fn classify_sig_type(guid: &str) -> EfiSigKind {
    match guid {
        "C1C41626-504C-4092-ACA9-41F936934328" => EfiSigKind::Sha256,
        "3C5766E8-269C-4E34-AA14-ED776E85B3B6" => EfiSigKind::Rsa2048,
        "A5C059A1-94E4-4AA7-87B5-AB155C2BF072" => EfiSigKind::X509,
        "826CA512-CF10-4AC9-B187-BE01496631BD" => EfiSigKind::Sha1,
        "3BD2A492-96C0-4079-B420-FCF98EF103ED" => EfiSigKind::X509Sha256,
        "7076876E-80C2-4EE6-AAD2-28B349A6865B" => EfiSigKind::X509Sha384,
        "446DBF63-2502-4CDA-BCFA-2465D2B0FE9D" => EfiSigKind::X509Sha512,
        other => EfiSigKind::Other(other.to_owned()),
    }
}

fn format_uefi_guid(u: &[u8]) -> String {
    let d1 = u32::from_le_bytes([u[0], u[1], u[2], u[3]]);
    let d2 = u16::from_le_bytes([u[4], u[5]]);
    let d3 = u16::from_le_bytes([u[6], u[7]]);
    format!(
        "{d1:08X}-{d2:04X}-{d3:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]
    )
}

/// Extract the Subject Common Name (CN) from a DER-encoded X.509 certificate
/// by locating the last `id-at-commonName` OID (`06 03 55 04 03`) followed by
/// an ASN.1 string (`UTF8String`, `PrintableString`, or `IA5String`).
fn extract_x509_subject_cn(der: &[u8]) -> Option<String> {
    const OID_CN: [u8; 5] = [0x06, 0x03, 0x55, 0x04, 0x03];
    let mut last_cn = None;
    let mut i = 0usize;
    while i + OID_CN.len() + 2 <= der.len() {
        if der[i..i + OID_CN.len()] == OID_CN {
            let tag = der[i + OID_CN.len()];
            if matches!(tag, 0x0C | 0x13 | 0x16) {
                let len_byte = der[i + OID_CN.len() + 1];
                if (len_byte & 0x80) == 0 {
                    let len = usize::from(len_byte);
                    let start = i + OID_CN.len() + 2;
                    if start + len <= der.len()
                        && let Ok(s) = core::str::from_utf8(&der[start..start + len])
                        && !s.trim().is_empty()
                    {
                        last_cn = Some(s.trim().to_owned());
                    }
                }
            }
        }
        i += 1;
    }
    last_cn
}

#[cfg(test)]
mod tests {
    use super::*;

    fn guid_bytes(d1: u32, d2: u16, d3: u16, d4: [u8; 8]) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[0..4].copy_from_slice(&d1.to_le_bytes());
        out[4..6].copy_from_slice(&d2.to_le_bytes());
        out[6..8].copy_from_slice(&d3.to_le_bytes());
        out[8..16].copy_from_slice(&d4);
        out
    }

    fn build_sig_list(sig_type: [u8; 16], entries: &[([u8; 16], &[u8])]) -> Vec<u8> {
        let sig_size = 16 + entries[0].1.len();
        let list_size = 28 + entries.len() * sig_size;
        let mut buf = Vec::with_capacity(list_size);
        buf.extend_from_slice(&sig_type);
        buf.extend_from_slice(&u32::try_from(list_size).unwrap().to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&u32::try_from(sig_size).unwrap().to_le_bytes());
        for (owner, data) in entries {
            buf.extend_from_slice(owner);
            buf.extend_from_slice(data);
        }
        buf
    }

    #[test]
    fn parses_sha256_and_x509_signature_lists() {
        let sha256_guid = guid_bytes(
            0xC1C4_1626,
            0x504C,
            0x4092,
            [0xAC, 0xA9, 0x41, 0xF9, 0x36, 0x93, 0x43, 0x28],
        );
        let x509_guid = guid_bytes(
            0xA5C0_59A1,
            0x94E4,
            0x4AA7,
            [0x87, 0xB5, 0xAB, 0x15, 0x5C, 0x2B, 0xF0, 0x72],
        );
        let ms_owner = guid_bytes(
            0x77FA_9ABD,
            0x0359,
            0x4D32,
            [0xBD, 0x60, 0x28, 0xF4, 0xE7, 0x8F, 0x78, 0x4B],
        );

        let mut blob = build_sig_list(
            sha256_guid,
            &[(ms_owner, &[0x11u8; 32]), (ms_owner, &[0x22u8; 32])],
        );
        let mut fake_der = vec![0x30, 0x20, 0x06, 0x03, 0x55, 0x04, 0x03, 0x13, 0x09];
        fake_der.extend_from_slice(b"Issuer CA");
        fake_der.extend_from_slice(&[0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x15]);
        fake_der.extend_from_slice(b"Windows UEFI CA 2023!");
        blob.extend_from_slice(&build_sig_list(x509_guid, &[(ms_owner, &fake_der)]));

        let parsed = parse_signature_database("db", &blob);
        assert_eq!(parsed.malformed_tail, 0);
        assert_eq!(parsed.entries.len(), 3);
        assert_eq!(parsed.entries[0].kind, EfiSigKind::Sha256);
        assert_eq!(
            parsed.entries[0].owner_guid,
            "77FA9ABD-0359-4D32-BD60-28F4E78F784B"
        );
        assert_eq!(parsed.entries[2].kind, EfiSigKind::X509);
        assert_eq!(
            parsed.entries[2].x509_subject_cn.as_deref(),
            Some("Windows UEFI CA 2023!")
        );
    }
}
