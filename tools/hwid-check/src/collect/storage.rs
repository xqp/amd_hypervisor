//! Physical disk, `NVMe` Identify, ATA SMART, GPT/MBR signatures, and NTFS
//! volume serial collector.

/// Collected serial numbers for a single fixed local volume (`X:\`).
#[derive(Clone, Debug, Default)]
pub struct VolumeInfo {
    /// Uppercase drive letter (e.g. `'C'`).
    pub letter: char,
    /// Filesystem name reported by `GetVolumeInformationW` (e.g. `"NTFS"`).
    pub fs_name: String,
    /// 32-bit volume serial from `GetVolumeInformationW`.
    pub win32_serial: Option<u32>,
    /// 64-bit NTFS volume serial from `FSCTL_GET_NTFS_VOLUME_DATA`.
    pub ntfs_ioctl_serial: Option<u64>,
    /// 64-bit NTFS volume serial read directly from the raw VBR boot sector
    /// (`\\.\X:` offset `0x48..0x50`).
    pub ntfs_vbr_serial: Option<u64>,
}

/// Collected identity for a single physical drive (`\\.\PhysicalDriveN`).
#[derive(Clone, Debug, Default)]
pub struct DiskInfo {
    /// Physical drive index.
    pub index: u32,
    /// Vendor string from `IOCTL_STORAGE_QUERY_PROPERTY`.
    pub vendor: String,
    /// Product/model string from `IOCTL_STORAGE_QUERY_PROPERTY`.
    pub product: String,
    /// Serial number from `IOCTL_STORAGE_QUERY_PROPERTY`.
    pub query_serial: String,
    /// Bus type raw code (`17` = `NVMe`, `11` = SATA, `7` = USB).
    pub bus_type: u8,
    /// Serial number from `NVMe` `IDENTIFY CONTROLLER`, if `NVMe`.
    pub nvme_serial: Option<String>,
    /// Model number from `NVMe` `IDENTIFY CONTROLLER`, if `NVMe`.
    pub nvme_model: Option<String>,
    /// Firmware revision from `NVMe` `IDENTIFY CONTROLLER`, if `NVMe`.
    pub nvme_firmware: Option<String>,
    /// ATA SMART Power-On Hours (`0x09`), if ATA SMART succeeded.
    pub smart_power_on_hours: Option<u32>,
    /// ATA SMART Power-Cycle Count (`0x0C`), if ATA SMART succeeded.
    pub smart_power_cycles: Option<u32>,
    /// Partition style (`"GPT"` or `"MBR"`).
    pub partition_style: Option<String>,
    /// GPT Disk GUID or MBR 32-bit signature from
    /// `IOCTL_DISK_GET_DRIVE_LAYOUT_EX`.
    pub disk_signature: Option<String>,
    /// Raw 32-bit MBR disk signature read from LBA 0 offset `0x1B8..0x1BC`
    /// (present on both MBR and Protective-MBR GPT disks).
    pub raw_mbr_signature: Option<u32>,
    /// Raw GPT Disk GUID read from LBA 1 (`EFI PART`) offset `0x38..0x48`.
    pub raw_gpt_guid: Option<String>,
}

/// Collected storage HWID report.
#[derive(Clone, Debug, Default)]
pub struct StorageReport {
    /// Error if no physical drives could be opened (typically missing admin
    /// rights).
    pub error: Option<String>,
    /// Enumerated physical drives.
    pub disks: Vec<DiskInfo>,
    /// Fixed local volumes with Win32, `FSCTL`, and raw VBR NTFS serials.
    pub volumes: Vec<VolumeInfo>,
    /// Volume serial number of `C:\`.
    pub system_volume_serial: Option<u32>,
}

/// Collect disk, `NVMe`, SMART, partition layout, and volume serial data.
#[must_use]
pub fn collect() -> StorageReport {
    #[cfg(windows)]
    {
        collect_windows()
    }
    #[cfg(not(windows))]
    {
        StorageReport {
            error: Some("nur unter Windows verfuegbar".to_owned()),
            ..Default::default()
        }
    }
}

#[cfg(windows)]
fn collect_windows() -> StorageReport {
    use windows_sys::Win32::{
        Foundation::{CloseHandle, ERROR_ACCESS_DENIED, GetLastError, INVALID_HANDLE_VALUE},
        Storage::FileSystem::{
            CreateFileW, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_SHARE_READ, FILE_SHARE_WRITE,
            OPEN_EXISTING,
        },
    };

    let mut report = StorageReport::default();
    collect_volumes(&mut report);

    let mut access_denied = false;
    for index in 0..16u32 {
        let path: Vec<u16> = format!("\\\\.\\PhysicalDrive{index}\0")
            .encode_utf16()
            .collect();
        // SAFETY: `path` is a NUL-terminated UTF-16 device path.
        let mut handle = unsafe {
            CreateFileW(
                path.as_ptr(),
                FILE_GENERIC_READ | FILE_GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                core::ptr::null(),
                OPEN_EXISTING,
                0,
                core::ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            // Fall back to read-only metadata query if write access is denied.
            // SAFETY: `path` is a NUL-terminated UTF-16 device path.
            handle = unsafe {
                CreateFileW(
                    path.as_ptr(),
                    0,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    core::ptr::null(),
                    OPEN_EXISTING,
                    0,
                    core::ptr::null_mut(),
                )
            };
        }
        if handle == INVALID_HANDLE_VALUE {
            // SAFETY: `GetLastError` is always safe.
            if unsafe { GetLastError() } == ERROR_ACCESS_DENIED {
                access_denied = true;
            }
            continue;
        }

        let mut info = DiskInfo {
            index,
            ..Default::default()
        };
        query_storage_device_property(handle, &mut info);
        query_nvme_identify(handle, &mut info);
        query_ata_smart(handle, &mut info);
        query_drive_layout(handle, &mut info);
        query_raw_disk_signatures(handle, &mut info);
        // SAFETY: `handle` is a valid handle returned by `CreateFileW`.
        unsafe { CloseHandle(handle) };

        report.disks.push(info);
    }

    if report.disks.is_empty() && access_denied {
        report.error = Some(
            "Kein Zugriff auf \\\\.\\PhysicalDriveX (als Administrator ausfuehren)".to_owned(),
        );
    }

    report
}

#[cfg(windows)]
fn query_storage_device_property(
    handle: windows_sys::Win32::Foundation::HANDLE,
    info: &mut DiskInfo,
) {
    use windows_sys::Win32::System::IO::DeviceIoControl;

    const IOCTL_STORAGE_QUERY_PROPERTY: u32 = 0x002D_1400;
    #[repr(C)]
    struct Query {
        property_id: u32,
        kind: u32,
        additional: [u8; 4],
    }

    let query = Query {
        property_id: 0, // StorageDeviceProperty
        kind: 0,        // PropertyStandardQuery
        additional: [0; 4],
    };
    let mut out = vec![0u8; 4096];
    let mut bytes_returned = 0u32;
    let query_len = u32::try_from(size_of::<Query>()).unwrap_or(12);
    let out_len = u32::try_from(out.len()).unwrap_or(4096);

    // SAFETY: `handle` is open; `query` and `out` are valid buffers of their
    // declared sizes.
    let ok = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_STORAGE_QUERY_PROPERTY,
            (&raw const query).cast(),
            query_len,
            out.as_mut_ptr().cast(),
            out_len,
            &raw mut bytes_returned,
            core::ptr::null_mut(),
        )
    };
    if ok == 0 || (bytes_returned as usize) < 36 {
        return;
    }
    let len = (bytes_returned as usize).min(out.len());
    let slice = &out[..len];
    let vendor_off = u32::from_le_bytes([slice[12], slice[13], slice[14], slice[15]]) as usize;
    let product_off = u32::from_le_bytes([slice[16], slice[17], slice[18], slice[19]]) as usize;
    let serial_off = u32::from_le_bytes([slice[24], slice[25], slice[26], slice[27]]) as usize;
    info.bus_type = slice[28];

    info.vendor = read_cstr(slice, vendor_off);
    info.product = read_cstr(slice, product_off);
    info.query_serial = read_cstr(slice, serial_off);
}

#[cfg(windows)]
fn query_nvme_identify(handle: windows_sys::Win32::Foundation::HANDLE, info: &mut DiskInfo) {
    use windows_sys::Win32::System::IO::DeviceIoControl;

    const IOCTL_STORAGE_QUERY_PROPERTY: u32 = 0x002D_1400;
    const STORAGE_ADAPTER_PROTOCOL_SPECIFIC: u32 = 49;
    const STORAGE_PROTOCOL_NVME: u32 = 3;
    const NVME_DATA_TYPE_IDENTIFY: u32 = 1;
    const NVME_CNS_CONTROLLER: u32 = 1;

    #[repr(C)]
    struct ProtocolSpecificData {
        protocol_type: u32,
        data_type: u32,
        request_value: u32,
        request_sub_value: u32,
        data_offset: u32,
        data_length: u32,
        fixed_return_data: u32,
        sub2: u32,
        sub3: u32,
        sub4: u32,
    }

    #[repr(C)]
    struct QueryHeader {
        property_id: u32,
        query_type: u32,
        specific: ProtocolSpecificData,
    }

    let hdr_size = size_of::<QueryHeader>();
    let total = hdr_size + 4096;
    let mut buf = vec![0u8; total];
    let query = QueryHeader {
        property_id: STORAGE_ADAPTER_PROTOCOL_SPECIFIC,
        query_type: 0,
        specific: ProtocolSpecificData {
            protocol_type: STORAGE_PROTOCOL_NVME,
            data_type: NVME_DATA_TYPE_IDENTIFY,
            request_value: NVME_CNS_CONTROLLER,
            request_sub_value: 0,
            data_offset: u32::try_from(size_of::<ProtocolSpecificData>()).unwrap_or(40),
            data_length: 4096,
            fixed_return_data: 0,
            sub2: 0,
            sub3: 0,
            sub4: 0,
        },
    };
    // SAFETY: `buf` is at least `hdr_size` bytes; copying `QueryHeader` bytes
    // initializes the input request.
    unsafe {
        core::ptr::copy_nonoverlapping((&raw const query).cast::<u8>(), buf.as_mut_ptr(), hdr_size);
    }

    let mut returned = 0u32;
    let total_u32 = u32::try_from(total).unwrap_or(0);
    // SAFETY: `handle` is open; `buf` is valid for both input and output of
    // `total_u32` bytes.
    let ok = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_STORAGE_QUERY_PROPERTY,
            buf.as_ptr().cast(),
            total_u32,
            buf.as_mut_ptr().cast(),
            total_u32,
            &raw mut returned,
            core::ptr::null_mut(),
        )
    };
    if ok == 0 || (returned as usize) < hdr_size + 72 {
        return;
    }

    let ident = &buf[hdr_size..];
    let sn = String::from_utf8_lossy(&ident[4..24]).trim().to_owned();
    let mn = String::from_utf8_lossy(&ident[24..64]).trim().to_owned();
    let fr = String::from_utf8_lossy(&ident[64..72]).trim().to_owned();
    if !sn.is_empty() {
        info.nvme_serial = Some(sn);
    }
    if !mn.is_empty() {
        info.nvme_model = Some(mn);
    }
    if !fr.is_empty() {
        info.nvme_firmware = Some(fr);
    }
}

#[cfg(windows)]
fn query_ata_smart(handle: windows_sys::Win32::Foundation::HANDLE, info: &mut DiskInfo) {
    use windows_sys::Win32::System::IO::DeviceIoControl;

    const IOCTL_ATA_PASS_THROUGH: u32 = 0x0004_D02C;

    #[repr(C)]
    struct AtaPassThroughEx {
        length: u16,
        ata_flags: u16,
        path_id: u8,
        target_id: u8,
        lun: u8,
        reserved_u8: u8,
        data_transfer_length: u32,
        timeout_value: u32,
        reserved_u32: u32,
        data_buffer_offset: usize,
        prev_task_file: [u8; 8],
        curr_task_file: [u8; 8],
    }

    let hdr_size = size_of::<AtaPassThroughEx>();
    let total = hdr_size + 512;
    let mut buf = vec![0u8; total];
    let req = AtaPassThroughEx {
        length: u16::try_from(hdr_size).unwrap_or(0),
        ata_flags: 0x02, // ATA_FLAGS_DATA_IN
        path_id: 0,
        target_id: 0,
        lun: 0,
        reserved_u8: 0,
        data_transfer_length: 512,
        timeout_value: 5,
        reserved_u32: 0,
        data_buffer_offset: hdr_size,
        prev_task_file: [0; 8],
        curr_task_file: [0xD0, 1, 0, 0x4F, 0xC2, 0xA0, 0xB0, 0],
    };
    // SAFETY: `buf` is at least `hdr_size` bytes.
    unsafe {
        core::ptr::copy_nonoverlapping((&raw const req).cast::<u8>(), buf.as_mut_ptr(), hdr_size);
    }

    let mut returned = 0u32;
    let total_u32 = u32::try_from(total).unwrap_or(0);
    // SAFETY: `handle` is open and `buf` is valid for `total_u32` bytes.
    let ok = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_ATA_PASS_THROUGH,
            buf.as_ptr().cast(),
            total_u32,
            buf.as_mut_ptr().cast(),
            total_u32,
            &raw mut returned,
            core::ptr::null_mut(),
        )
    };
    if ok == 0 || (returned as usize) < hdr_size + 362 {
        return;
    }

    let smart = &buf[hdr_size..];
    for idx in 0..30usize {
        let base = 2 + idx * 12;
        if base + 12 > smart.len() {
            break;
        }
        let id = smart[base];
        let raw = u32::from_le_bytes([
            smart[base + 5],
            smart[base + 6],
            smart[base + 7],
            smart[base + 8],
        ]);
        match id {
            0x09 => info.smart_power_on_hours = Some(raw),
            0x0C => info.smart_power_cycles = Some(raw),
            _ => {}
        }
    }
}

#[cfg(windows)]
fn query_drive_layout(handle: windows_sys::Win32::Foundation::HANDLE, info: &mut DiskInfo) {
    use windows_sys::Win32::System::IO::DeviceIoControl;

    const IOCTL_DISK_GET_DRIVE_LAYOUT_EX: u32 = 0x0007_0050;
    let mut out = vec![0u8; 8192];
    let mut returned = 0u32;
    let out_len = u32::try_from(out.len()).unwrap_or(8192);

    // SAFETY: `handle` is open and `out` is valid for `out_len` bytes.
    let ok = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_DISK_GET_DRIVE_LAYOUT_EX,
            core::ptr::null(),
            0,
            out.as_mut_ptr().cast(),
            out_len,
            &raw mut returned,
            core::ptr::null_mut(),
        )
    };
    if ok == 0 || (returned as usize) < 24 {
        return;
    }

    let style = u32::from_le_bytes([out[0], out[1], out[2], out[3]]);
    match style {
        0 => {
            info.partition_style = Some("MBR".to_owned());
            let sig = u32::from_le_bytes([out[8], out[9], out[10], out[11]]);
            info.disk_signature = Some(format!("{sig:08X}"));
        }
        1 => {
            info.partition_style = Some("GPT".to_owned());
            let u = &out[8..24];
            let d1 = u32::from_le_bytes([u[0], u[1], u[2], u[3]]);
            let d2 = u16::from_le_bytes([u[4], u[5]]);
            let d3 = u16::from_le_bytes([u[6], u[7]]);
            info.disk_signature = Some(format!(
                "{d1:08X}-{d2:04X}-{d3:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
                u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]
            ));
        }
        _ => {}
    }
}

#[cfg(windows)]
fn read_cstr(buf: &[u8], offset: usize) -> String {
    if offset == 0 || offset >= buf.len() {
        return String::new();
    }
    let slice = &buf[offset..];
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    String::from_utf8_lossy(&slice[..end]).trim().to_owned()
}

#[cfg(windows)]
fn collect_volumes(report: &mut StorageReport) {
    use windows_sys::Win32::Storage::FileSystem::{
        GetDriveTypeW, GetLogicalDrives, GetVolumeInformationW,
    };

    const DRIVE_FIXED: u32 = 3;

    // SAFETY: `GetLogicalDrives` takes no arguments and returns a bitmask.
    let mask = unsafe { GetLogicalDrives() };
    for bit in 0..26u8 {
        if (mask & (1u32 << bit)) == 0 {
            continue;
        }
        let letter = char::from(b'A' + bit);
        let root_w: Vec<u16> = format!("{letter}:\\\0").encode_utf16().collect();
        // SAFETY: `root_w` is NUL-terminated UTF-16.
        if unsafe { GetDriveTypeW(root_w.as_ptr()) } != DRIVE_FIXED {
            continue;
        }

        let mut vol_serial = 0u32;
        let mut fs_buf = [0u16; 64];
        // SAFETY: `root_w` is NUL-terminated UTF-16; `vol_serial` and `fs_buf`
        // are valid out-buffers of their declared sizes.
        let ok = unsafe {
            GetVolumeInformationW(
                root_w.as_ptr(),
                core::ptr::null_mut(),
                0,
                &raw mut vol_serial,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                fs_buf.as_mut_ptr(),
                u32::try_from(fs_buf.len()).unwrap_or(64),
            )
        };
        if ok == 0 {
            continue;
        }
        let fs_len = fs_buf.iter().position(|&c| c == 0).unwrap_or(fs_buf.len());
        let fs_name = String::from_utf16_lossy(&fs_buf[..fs_len]);

        let mut info = VolumeInfo {
            letter,
            fs_name,
            win32_serial: Some(vol_serial),
            ntfs_ioctl_serial: None,
            ntfs_vbr_serial: None,
        };
        if letter == 'C' {
            report.system_volume_serial = Some(vol_serial);
        }

        if info.fs_name.eq_ignore_ascii_case("NTFS") {
            query_ntfs_serials(letter, &mut info);
        }

        report.volumes.push(info);
    }
}

#[cfg(windows)]
fn query_ntfs_serials(letter: char, info: &mut VolumeInfo) {
    use windows_sys::Win32::{
        Foundation::{CloseHandle, INVALID_HANDLE_VALUE},
        Storage::FileSystem::{
            CreateFileW, FILE_GENERIC_READ, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
            ReadFile,
        },
        System::IO::DeviceIoControl,
    };

    const FSCTL_GET_NTFS_VOLUME_DATA: u32 = 0x0009_0064;

    let dev_w: Vec<u16> = format!("\\\\.\\{letter}:\0").encode_utf16().collect();
    // SAFETY: `dev_w` is a NUL-terminated UTF-16 volume device path.
    let handle = unsafe {
        CreateFileW(
            dev_w.as_ptr(),
            FILE_GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            core::ptr::null(),
            OPEN_EXISTING,
            0,
            core::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return;
    }

    let mut ntfs_data = [0u8; 96];
    let mut returned = 0u32;
    // SAFETY: `handle` is open and `ntfs_data` is 96 bytes, which holds
    // `NTFS_VOLUME_DATA_BUFFER` (starting with the 8-byte
    // `VolumeSerialNumber`).
    let ioctl_ok = unsafe {
        DeviceIoControl(
            handle,
            FSCTL_GET_NTFS_VOLUME_DATA,
            core::ptr::null(),
            0,
            ntfs_data.as_mut_ptr().cast(),
            u32::try_from(ntfs_data.len()).unwrap_or(96),
            &raw mut returned,
            core::ptr::null_mut(),
        )
    };
    if ioctl_ok != 0 && returned >= 8 {
        info.ntfs_ioctl_serial = Some(u64::from_le_bytes([
            ntfs_data[0],
            ntfs_data[1],
            ntfs_data[2],
            ntfs_data[3],
            ntfs_data[4],
            ntfs_data[5],
            ntfs_data[6],
            ntfs_data[7],
        ]));
    }

    let mut vbr = [0u8; 512];
    let mut read = 0u32;
    // SAFETY: `handle` is open for read and `vbr` is a valid 512-byte sector
    // buffer.
    let read_ok = unsafe {
        ReadFile(
            handle,
            vbr.as_mut_ptr(),
            512,
            &raw mut read,
            core::ptr::null_mut(),
        )
    };
    if read_ok != 0 && read >= 0x50 {
        info.ntfs_vbr_serial = parse_ntfs_vbr_serial(&vbr);
    }

    // SAFETY: `handle` is a valid handle returned by `CreateFileW`.
    unsafe { CloseHandle(handle) };
}

#[cfg(windows)]
fn query_raw_disk_signatures(handle: windows_sys::Win32::Foundation::HANDLE, info: &mut DiskInfo) {
    use windows_sys::Win32::Storage::FileSystem::ReadFile;

    // 8 KiB covers LBA 0 + LBA 1 for both 512-byte and 4096-byte sector disks.
    let mut sectors = vec![0u8; 8192];
    let mut read = 0u32;
    // SAFETY: `handle` is open and `sectors` is a valid 8192-byte buffer.
    let ok = unsafe {
        ReadFile(
            handle,
            sectors.as_mut_ptr(),
            u32::try_from(sectors.len()).unwrap_or(8192),
            &raw mut read,
            core::ptr::null_mut(),
        )
    };
    if ok == 0 || read < 512 {
        return;
    }
    let valid = &sectors[..(read as usize).min(sectors.len())];
    let (mbr_sig, gpt_guid) = parse_raw_disk_signatures(valid);
    info.raw_mbr_signature = mbr_sig;
    info.raw_gpt_guid = gpt_guid;
}

/// Parse the 64-bit NTFS Volume Serial Number from a raw VBR boot sector
/// (OEM ID `"NTFS    "` at `0x03..0x0B`, serial at `0x48..0x50`).
#[must_use]
pub fn parse_ntfs_vbr_serial(vbr: &[u8]) -> Option<u64> {
    if vbr.len() < 0x50 || &vbr[3..11] != b"NTFS    " {
        return None;
    }
    Some(u64::from_le_bytes([
        vbr[0x48], vbr[0x49], vbr[0x4A], vbr[0x4B], vbr[0x4C], vbr[0x4D], vbr[0x4E], vbr[0x4F],
    ]))
}

/// Parse the raw MBR 32-bit disk signature (LBA 0 offset `0x1B8..0x1BC`) and
/// optional GPT Disk GUID (LBA 1 `"EFI PART"` offset `0x38..0x48` at 512B or
/// 4096B sector stride).
#[must_use]
pub fn parse_raw_disk_signatures(sectors: &[u8]) -> (Option<u32>, Option<String>) {
    let mbr_sig = if sectors.len() >= 512 && sectors[510] == 0x55 && sectors[511] == 0xAA {
        Some(u32::from_le_bytes([
            sectors[0x1B8],
            sectors[0x1B9],
            sectors[0x1BA],
            sectors[0x1BB],
        ]))
    } else {
        None
    };

    let mut gpt_guid = None;
    for lba1 in [512usize, 4096usize] {
        if sectors.len() >= lba1 + 0x48 && &sectors[lba1..lba1 + 8] == b"EFI PART" {
            let u = &sectors[lba1 + 0x38..lba1 + 0x48];
            let d1 = u32::from_le_bytes([u[0], u[1], u[2], u[3]]);
            let d2 = u16::from_le_bytes([u[4], u[5]]);
            let d3 = u16::from_le_bytes([u[6], u[7]]);
            gpt_guid = Some(format!(
                "{d1:08X}-{d2:04X}-{d3:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
                u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]
            ));
            break;
        }
    }

    (mbr_sig, gpt_guid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ntfs_vbr_64bit_serial() {
        let mut vbr = [0u8; 512];
        vbr[3..11].copy_from_slice(b"NTFS    ");
        vbr[0x48..0x50].copy_from_slice(&0x1122_3344_5566_7788u64.to_le_bytes());
        assert_eq!(parse_ntfs_vbr_serial(&vbr), Some(0x1122_3344_5566_7788));

        vbr[3..11].copy_from_slice(b"MSDOS5.0");
        assert_eq!(parse_ntfs_vbr_serial(&vbr), None);
    }

    #[test]
    fn parses_raw_mbr_signature_and_gpt_guid() {
        let mut buf = vec![0u8; 1024];
        buf[0x1B8..0x1BC].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
        buf[510] = 0x55;
        buf[511] = 0xAA;
        buf[512..520].copy_from_slice(b"EFI PART");
        buf[512 + 0x38..512 + 0x48].copy_from_slice(&[
            0x10, 0x32, 0x54, 0x76, 0x98, 0xBA, 0xDC, 0xFE, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
            0x07, 0x08,
        ]);

        let (mbr, gpt) = parse_raw_disk_signatures(&buf);
        assert_eq!(mbr, Some(0xDEAD_BEEF));
        assert_eq!(gpt.as_deref(), Some("76543210-BA98-FEDC-0102-030405060708"));
    }
}
