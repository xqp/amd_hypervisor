//! Network adapter enumeration and NDIS permanent-vs-current MAC comparison.

/// Collected network interface HWID details.
#[derive(Clone, Debug, Default)]
pub struct NicInfo {
    /// User-friendly name (e.g. `"Ethernet"`).
    pub friendly_name: String,
    /// Hardware description string.
    pub description: String,
    /// Current MAC address from IP Helper.
    pub current_mac: Option<[u8; 6]>,
    /// Permanent (burned-in) MAC from `IOCTL_NDIS_QUERY_GLOBAL_STATS`.
    pub permanent_mac: Option<[u8; 6]>,
}

/// Collected network HWID report.
#[derive(Clone, Debug, Default)]
pub struct NetworkReport {
    /// Error if adapters could not be enumerated.
    pub error: Option<String>,
    /// Enumerated non-loopback network interfaces with 6-byte MACs.
    pub adapters: Vec<NicInfo>,
}

/// Enumerate network adapters and query permanent MACs via NDIS IOCTL.
#[must_use]
pub fn collect() -> NetworkReport {
    #[cfg(windows)]
    {
        collect_windows()
    }
    #[cfg(not(windows))]
    {
        NetworkReport {
            error: Some("nur unter Windows verfuegbar".to_owned()),
            ..Default::default()
        }
    }
}

#[cfg(windows)]
fn collect_windows() -> NetworkReport {
    use windows_sys::Win32::{
        Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_SUCCESS},
        NetworkManagement::IpHelper::{
            GAA_FLAG_INCLUDE_GATEWAYS, GetAdaptersAddresses, IP_ADAPTER_ADDRESSES_LH,
        },
    };

    const AF_UNSPEC: u32 = 0;
    const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;

    let mut report = NetworkReport::default();
    let mut buf_len = 16_384u32;
    let mut buf = vec![0u8; buf_len as usize];

    for _ in 0..3 {
        // SAFETY: `buf` is valid for `buf_len` bytes; `GetAdaptersAddresses` writes
        // linked records into it.
        let rc = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC,
                GAA_FLAG_INCLUDE_GATEWAYS,
                core::ptr::null(),
                buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>(),
                &raw mut buf_len,
            )
        };
        if rc == ERROR_BUFFER_OVERFLOW {
            buf.resize(buf_len as usize, 0);
            continue;
        }
        if rc != ERROR_SUCCESS {
            report.error = Some(format!("GetAdaptersAddresses fehlgeschlagen ({rc})"));
            return report;
        }
        break;
    }

    let mut cur = buf.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
    while !cur.is_null() {
        // SAFETY: `cur` points inside `buf` to a valid `IP_ADAPTER_ADDRESSES_LH`
        // populated by Windows.
        let entry = unsafe { &*cur };
        if entry.IfType != IF_TYPE_SOFTWARE_LOOPBACK && entry.PhysicalAddressLength == 6 {
            let mut mac = [0u8; 6];
            mac.copy_from_slice(&entry.PhysicalAddress[..6]);

            let adapter_name = read_ansi_ptr(entry.AdapterName);
            let friendly_name = read_wide_ptr(entry.FriendlyName);
            let description = read_wide_ptr(entry.Description);
            let permanent_mac = query_ndis_permanent_mac(&adapter_name);

            report.adapters.push(NicInfo {
                friendly_name,
                description,
                current_mac: Some(mac),
                permanent_mac,
            });
        }
        cur = entry.Next;
    }

    report
}

#[cfg(windows)]
fn query_ndis_permanent_mac(adapter_guid: &str) -> Option<[u8; 6]> {
    use windows_sys::Win32::{
        Foundation::{CloseHandle, INVALID_HANDLE_VALUE},
        Storage::FileSystem::{CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING},
        System::IO::DeviceIoControl,
    };

    const IOCTL_NDIS_QUERY_GLOBAL_STATS: u32 = 0x0017_0002;
    const OID_802_3_PERMANENT_ADDRESS: u32 = 0x0101_0101;

    if adapter_guid.is_empty() {
        return None;
    }
    let path: Vec<u16> = format!("\\\\.\\{adapter_guid}\0").encode_utf16().collect();
    // SAFETY: `path` is a NUL-terminated UTF-16 device path.
    let handle = unsafe {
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
    if handle == INVALID_HANDLE_VALUE {
        return None;
    }

    let oid = OID_802_3_PERMANENT_ADDRESS;
    let mut mac = [0u8; 6];
    let mut returned = 0u32;
    // SAFETY: `handle` is open; `oid` is 4 bytes and `mac` is 6 bytes.
    let ok = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_NDIS_QUERY_GLOBAL_STATS,
            (&raw const oid).cast(),
            4,
            mac.as_mut_ptr().cast(),
            6,
            &raw mut returned,
            core::ptr::null_mut(),
        )
    };
    // SAFETY: `handle` is a valid handle returned by `CreateFileW`.
    unsafe { CloseHandle(handle) };

    if ok != 0 && returned >= 6 {
        Some(mac)
    } else {
        None
    }
}

#[cfg(windows)]
fn read_ansi_ptr(ptr: *const u8) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut bytes = Vec::new();
    let mut i = 0usize;
    loop {
        // SAFETY: `ptr` is a NUL-terminated C string provided by Windows.
        let b = unsafe { *ptr.add(i) };
        if b == 0 || i > 512 {
            break;
        }
        bytes.push(b);
        i += 1;
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

#[cfg(windows)]
fn read_wide_ptr(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut units = Vec::new();
    let mut i = 0usize;
    loop {
        // SAFETY: `ptr` is a NUL-terminated UTF-16 string provided by Windows.
        let u = unsafe { *ptr.add(i) };
        if u == 0 || i > 512 {
            break;
        }
        units.push(u);
        i += 1;
    }
    String::from_utf16_lossy(&units)
}
