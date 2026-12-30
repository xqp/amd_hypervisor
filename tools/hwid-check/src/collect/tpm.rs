//! TPM 2.0 capability, Endorsement Key, and PCR measurements via Windows TBS.

use crate::report::{hex_encode, sha256_hex};

/// Collected TPM 2.0 identity and measurement state.
#[derive(Clone, Debug, Default)]
pub struct TpmReport {
    /// Error if the TPM could not be opened or queried.
    pub error: Option<String>,
    /// Whether a TPM 2.0 context was opened successfully.
    pub present: bool,
    /// 4-character ASCII manufacturer ID from `TPM_PT_MANUFACTURER`.
    pub manufacturer_id: Option<String>,
    /// Friendly vendor name mapped from `manufacturer_id`.
    pub manufacturer_name: Option<String>,
    /// Raw `TPM_PT_VENDOR_TPM_TYPE` value.
    pub vendor_tpm_type: Option<u32>,
    /// Raw `TPM_PT_FIRMWARE_VERSION_1` value.
    pub firmware_version_1: Option<u32>,
    /// SHA-256 of the RSA-2048 EK public area (`0x81010001`), if present.
    pub ek_public_sha256: Option<String>,
    /// Size of the EK certificate NV index (`0x01C00002`), if present.
    pub ek_cert_nv_size: Option<u16>,
    /// SHA-256 PCR0 digest hex.
    pub pcr0_sha256: Option<String>,
    /// SHA-256 PCR7 digest hex.
    pub pcr7_sha256: Option<String>,
    /// SHA-256 PCR14 digest hex.
    pub pcr14_sha256: Option<String>,
}

/// Map a 4-byte TPM manufacturer ID to a known vendor name.
#[must_use]
pub fn lookup_tpm_vendor(id: &str) -> &'static str {
    match id.trim_matches(['\0', ' ']) {
        "AMD" => "Advanced Micro Devices",
        "ATML" => "Atmel",
        "BRCM" => "Broadcom",
        "GOOG" => "Google",
        "IBM" => "IBM",
        "IFX" => "Infineon",
        "INTC" => "Intel",
        "LEN" => "Lenovo",
        "MSFT" => "Microsoft",
        "NTC" => "Nuvoton Technology",
        "QCOM" => "Qualcomm",
        "SMSN" => "Samsung",
        "STM" => "STMicroelectronics",
        "WEC" => "Winbond",
        "SW" => "Software TPM Emulator",
        "VMW" => "VMware Virtual TPM",
        "QEMU" => "QEMU swtpm",
        _ => "Unknown",
    }
}

/// Query TPM 2.0 properties, EK, and PCRs via `tbs.dll`.
#[must_use]
pub fn collect() -> TpmReport {
    #[cfg(windows)]
    {
        collect_windows()
    }
    #[cfg(not(windows))]
    {
        TpmReport {
            error: Some("nur unter Windows verfuegbar".to_owned()),
            ..Default::default()
        }
    }
}

#[cfg(windows)]
#[repr(C)]
struct TbsContextParams2 {
    version: u32,
    flags: u32,
}

#[cfg(windows)]
#[link(name = "tbs")]
unsafe extern "system" {
    fn Tbsi_Context_Create(
        params: *const TbsContextParams2,
        handle: *mut *mut core::ffi::c_void,
    ) -> u32;
    fn Tbsip_Submit_Command(
        handle: *mut core::ffi::c_void,
        locality: u32,
        priority: u32,
        cmd: *const u8,
        cmd_len: u32,
        rsp: *mut u8,
        rsp_len: *mut u32,
    ) -> u32;
    fn Tbsip_Context_Close(handle: *mut core::ffi::c_void) -> u32;
}

#[cfg(windows)]
fn collect_windows() -> TpmReport {
    const TBS_CONTEXT_VERSION_TWO: u32 = 2;
    const INCLUDE_TPM20: u32 = 0x04;
    const TPM_PT_MANUFACTURER: u32 = 0x0000_0105;
    const TPM_PT_VENDOR_TPM_TYPE: u32 = 0x0000_010A;
    const TPM_PT_FIRMWARE_VERSION_1: u32 = 0x0000_010B;
    const TPM_EK_HANDLE_RSA2048: u32 = 0x8101_0001;
    const TPM_NV_EK_RSA_CERT: u32 = 0x01C0_0002;

    let mut report = TpmReport::default();
    let params = TbsContextParams2 {
        version: TBS_CONTEXT_VERSION_TWO,
        flags: INCLUDE_TPM20,
    };
    let mut handle: *mut core::ffi::c_void = core::ptr::null_mut();
    // SAFETY: `params` and `handle` are valid pointers for `Tbsi_Context_Create`.
    let rc = unsafe { Tbsi_Context_Create(&raw const params, &raw mut handle) };
    if rc != 0 || handle.is_null() {
        report.error = Some(format!(
            "Tbsi_Context_Create fehlgeschlagen (0x{rc:08X}; kein TPM 2.0 oder TBS-Zugriff verweigert)"
        ));
        return report;
    }

    report.present = true;

    if let Some(mfr) = tpm2_get_property(handle, TPM_PT_MANUFACTURER) {
        let bytes = mfr.to_be_bytes();
        let id = String::from_utf8_lossy(&bytes)
            .trim_matches('\0')
            .to_owned();
        report.manufacturer_name = Some(lookup_tpm_vendor(&id).to_owned());
        report.manufacturer_id = Some(id);
    }
    report.vendor_tpm_type = tpm2_get_property(handle, TPM_PT_VENDOR_TPM_TYPE);
    report.firmware_version_1 = tpm2_get_property(handle, TPM_PT_FIRMWARE_VERSION_1);
    report.ek_public_sha256 = tpm2_read_public_hash(handle, TPM_EK_HANDLE_RSA2048);
    report.ek_cert_nv_size = tpm2_nv_read_public_size(handle, TPM_NV_EK_RSA_CERT);
    report.pcr0_sha256 = tpm2_read_pcr_sha256(handle, 0);
    report.pcr7_sha256 = tpm2_read_pcr_sha256(handle, 7);
    report.pcr14_sha256 = tpm2_read_pcr_sha256(handle, 14);

    // SAFETY: `handle` was successfully opened by `Tbsi_Context_Create`.
    unsafe { Tbsip_Context_Close(handle) };
    report
}

#[cfg(windows)]
fn tpm2_submit(handle: *mut core::ffi::c_void, cmd: &[u8]) -> Option<Vec<u8>> {
    const TBS_COMMAND_LOCALITY_ZERO: u32 = 0;
    const TBS_COMMAND_PRIORITY_NORMAL: u32 = 200;

    let mut rsp = vec![0u8; 4096];
    let mut rsp_len = u32::try_from(rsp.len()).ok()?;
    let cmd_len = u32::try_from(cmd.len()).ok()?;
    // SAFETY: `handle` is an open TBS context; `cmd` and `rsp` are valid buffers.
    let rc = unsafe {
        Tbsip_Submit_Command(
            handle,
            TBS_COMMAND_LOCALITY_ZERO,
            TBS_COMMAND_PRIORITY_NORMAL,
            cmd.as_ptr(),
            cmd_len,
            rsp.as_mut_ptr(),
            &raw mut rsp_len,
        )
    };
    if rc != 0 || (rsp_len as usize) < 10 {
        return None;
    }
    rsp.truncate(rsp_len as usize);
    let tpm_rc = u32::from_be_bytes([rsp[6], rsp[7], rsp[8], rsp[9]]);
    if tpm_rc != 0 {
        return None;
    }
    Some(rsp)
}

#[cfg(windows)]
fn tpm2_get_property(handle: *mut core::ffi::c_void, property: u32) -> Option<u32> {
    let mut cmd = Vec::with_capacity(22);
    cmd.extend_from_slice(&0x8001u16.to_be_bytes());
    cmd.extend_from_slice(&22u32.to_be_bytes());
    cmd.extend_from_slice(&0x0000_017Au32.to_be_bytes()); // TPM_CC_GetCapability
    cmd.extend_from_slice(&0x0000_0006u32.to_be_bytes()); // TPM_CAP_TPM_PROPERTIES
    cmd.extend_from_slice(&property.to_be_bytes());
    cmd.extend_from_slice(&1u32.to_be_bytes());

    let rsp = tpm2_submit(handle, &cmd)?;
    // Header(10) + moreData(1) + capability(4) + count(4) + prop(4) + value(4) = 27
    if rsp.len() < 27 {
        return None;
    }
    let count = u32::from_be_bytes([rsp[15], rsp[16], rsp[17], rsp[18]]);
    if count == 0 {
        return None;
    }
    Some(u32::from_be_bytes([rsp[23], rsp[24], rsp[25], rsp[26]]))
}

#[cfg(windows)]
fn tpm2_read_public_hash(handle: *mut core::ffi::c_void, object_handle: u32) -> Option<String> {
    let mut cmd = Vec::with_capacity(14);
    cmd.extend_from_slice(&0x8001u16.to_be_bytes());
    cmd.extend_from_slice(&14u32.to_be_bytes());
    cmd.extend_from_slice(&0x0000_0173u32.to_be_bytes()); // TPM_CC_ReadPublic
    cmd.extend_from_slice(&object_handle.to_be_bytes());

    let rsp = tpm2_submit(handle, &cmd)?;
    if rsp.len() < 12 {
        return None;
    }
    let pub_size = usize::from(u16::from_be_bytes([rsp[10], rsp[11]]));
    if pub_size == 0 || 12 + pub_size > rsp.len() {
        return None;
    }
    Some(sha256_hex(&rsp[12..12 + pub_size]))
}

#[cfg(windows)]
fn tpm2_nv_read_public_size(handle: *mut core::ffi::c_void, nv_index: u32) -> Option<u16> {
    let mut cmd = Vec::with_capacity(14);
    cmd.extend_from_slice(&0x8001u16.to_be_bytes());
    cmd.extend_from_slice(&14u32.to_be_bytes());
    cmd.extend_from_slice(&0x0000_0169u32.to_be_bytes()); // TPM_CC_NV_ReadPublic
    cmd.extend_from_slice(&nv_index.to_be_bytes());

    let rsp = tpm2_submit(handle, &cmd)?;
    // Header(10) + nvPublic.size(2) + nvIndex(4) + nameAlg(2) + attributes(4) +
    // authPolicy.size(2)
    if rsp.len() < 26 {
        return None;
    }
    let auth_policy_len = usize::from(u16::from_be_bytes([rsp[22], rsp[23]]));
    let data_size_off = 24 + auth_policy_len;
    if data_size_off + 2 > rsp.len() {
        return None;
    }
    Some(u16::from_be_bytes([
        rsp[data_size_off],
        rsp[data_size_off + 1],
    ]))
}

#[cfg(windows)]
fn tpm2_read_pcr_sha256(handle: *mut core::ffi::c_void, pcr_index: u8) -> Option<String> {
    if pcr_index >= 24 {
        return None;
    }
    let mut bitmap = [0u8; 3];
    bitmap[usize::from(pcr_index / 8)] = 1u8 << (pcr_index % 8);

    let mut cmd = Vec::with_capacity(20);
    cmd.extend_from_slice(&0x8001u16.to_be_bytes());
    cmd.extend_from_slice(&20u32.to_be_bytes());
    cmd.extend_from_slice(&0x0000_017Eu32.to_be_bytes()); // TPM_CC_PCR_Read
    cmd.extend_from_slice(&1u32.to_be_bytes()); // count = 1
    cmd.extend_from_slice(&0x000Bu16.to_be_bytes()); // TPM_ALG_SHA256
    cmd.push(3u8);
    cmd.extend_from_slice(&bitmap);

    let rsp = tpm2_submit(handle, &cmd)?;
    // Header(10) + updateCounter(4) + pcrSel.count(4) + alg(2) + sizeOfSel(1) +
    // sel(3) + pcrValues.count(4) + digestSize(2) + digest(32) = 62
    if rsp.len() < 62 {
        return None;
    }
    let digest_len = usize::from(u16::from_be_bytes([rsp[28], rsp[29]]));
    if digest_len != 32 || rsp.len() < 30 + 32 {
        return None;
    }
    Some(hex_encode(&rsp[30..62]))
}
