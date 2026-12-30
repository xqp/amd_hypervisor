//! `KUSER_SHARED_DATA` direct memory reader (`0x7FFE0000`) and
//! `NtQuerySystemInformation` Code Integrity / HVCI / DMA Guard probes.

/// Collected OS kernel-memory and platform-integrity state.
#[derive(Clone, Debug, Default)]
pub struct SystemReport {
    /// Windows major version from `KUSER_SHARED_DATA`.
    pub nt_major: Option<u32>,
    /// Windows minor version from `KUSER_SHARED_DATA`.
    pub nt_minor: Option<u32>,
    /// Windows build number from `KUSER_SHARED_DATA`.
    pub nt_build: Option<u32>,
    /// `NtSystemRoot` string from `KUSER_SHARED_DATA`.
    pub nt_system_root: Option<String>,
    /// Monotonic `BootId` counter from `KUSER_SHARED_DATA`.
    pub boot_id: Option<u32>,
    /// `KdDebuggerEnabled` byte from `KUSER_SHARED_DATA`.
    pub kd_debugger_enabled: Option<bool>,
    /// `SafeBootMode` byte from `KUSER_SHARED_DATA`.
    pub safe_boot_mode: Option<bool>,
    /// Total physical RAM pages from `KUSER_SHARED_DATA`.
    pub physical_pages: Option<u32>,
    /// Raw `CodeIntegrityOptions` flags from `SystemCodeIntegrityInformation`
    /// (`0x67`).
    pub ci_options: Option<u32>,
    /// Whether Code Integrity (`0x01`) is enabled.
    pub ci_enabled: Option<bool>,
    /// Whether Test Signing (`0x02`) is enabled.
    pub testsigning_enabled: Option<bool>,
    /// Whether Debug Mode (`0x80`) is enabled in CI options.
    pub ci_debug_enabled: Option<bool>,
    /// Whether HVCI / KMCI (`0x400`) is enabled.
    pub hvci_enabled: Option<bool>,
    /// Whether VBS Secure Kernel is running
    /// (`SystemIsolatedUserModeInformation` `0xA5`).
    pub secure_kernel_running: Option<bool>,
    /// Kernel DMA Guard policy enabled (`SystemDmaGuardPolicyInformation`
    /// `0xCE`).
    pub dma_guard_enabled: Option<bool>,
}

/// Read `KUSER_SHARED_DATA` and query Code Integrity / HVCI / DMA Guard status.
#[must_use]
pub fn collect() -> SystemReport {
    #[cfg(windows)]
    {
        collect_windows()
    }
    #[cfg(not(windows))]
    {
        SystemReport::default()
    }
}

#[cfg(windows)]
#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtQuerySystemInformation(
        class: u32,
        info: *mut core::ffi::c_void,
        length: u32,
        return_length: *mut u32,
    ) -> i32;
}

#[cfg(windows)]
fn collect_windows() -> SystemReport {
    let mut report = SystemReport::default();
    read_kuser_shared_data(&mut report);
    query_code_integrity(&mut report);
    query_isolated_user_mode(&mut report);
    query_dma_guard(&mut report);
    report
}

#[cfg(windows)]
fn read_kuser_shared_data(report: &mut SystemReport) {
    const KUSD_BASE: usize = 0x7FFE_0000;
    const OFF_NT_SYSTEM_ROOT: usize = 0x030;
    const OFF_NT_BUILD_NUMBER: usize = 0x260;
    const OFF_NT_MAJOR_VERSION: usize = 0x26C;
    const OFF_NT_MINOR_VERSION: usize = 0x270;
    const OFF_BOOT_ID: usize = 0x2C4;
    const OFF_KD_DEBUGGER_ENABLED: usize = 0x2D4;
    const OFF_PHYSICAL_PAGES: usize = 0x2E8;
    const OFF_SAFE_BOOT_MODE: usize = 0x2EC;

    let read_u32 = |off: usize| -> u32 {
        let ptr = (KUSD_BASE + off) as *const u32;
        // SAFETY: `0x7FFE0000` is the architectural read-only `KUSER_SHARED_DATA`
        // page mapped into every Windows usermode process at fixed offsets.
        unsafe { ptr.read_volatile() }
    };
    let read_u8 = |off: usize| -> u8 {
        let ptr = (KUSD_BASE + off) as *const u8;
        // SAFETY: Same fixed read-only `KUSER_SHARED_DATA` mapping.
        unsafe { ptr.read_volatile() }
    };

    report.nt_build = Some(read_u32(OFF_NT_BUILD_NUMBER));
    report.nt_major = Some(read_u32(OFF_NT_MAJOR_VERSION));
    report.nt_minor = Some(read_u32(OFF_NT_MINOR_VERSION));
    report.boot_id = Some(read_u32(OFF_BOOT_ID));
    report.kd_debugger_enabled = Some(read_u8(OFF_KD_DEBUGGER_ENABLED) != 0);
    report.physical_pages = Some(read_u32(OFF_PHYSICAL_PAGES));
    report.safe_boot_mode = Some(read_u8(OFF_SAFE_BOOT_MODE) != 0);

    let mut root_units = [0u16; 260];
    let src = (KUSD_BASE + OFF_NT_SYSTEM_ROOT) as *const u16;
    for (idx, dst) in root_units.iter_mut().enumerate() {
        // SAFETY: `NtSystemRoot` is a 260-element `WCHAR` array inside
        // `KUSER_SHARED_DATA`.
        let ch = unsafe { src.add(idx).read_volatile() };
        if ch == 0 {
            report.nt_system_root = Some(String::from_utf16_lossy(&root_units[..idx]));
            break;
        }
        *dst = ch;
    }
}

#[cfg(windows)]
fn query_code_integrity(report: &mut SystemReport) {
    const SYSTEM_CODEINTEGRITY_INFORMATION: u32 = 0x67;
    #[repr(C)]
    struct CiInfo {
        length: u32,
        options: u32,
    }

    let mut ci = CiInfo {
        length: 8,
        options: 0,
    };
    let mut ret = 0u32;
    // SAFETY: `ci` is initialized with its exact byte size and valid for writes.
    let status = unsafe {
        NtQuerySystemInformation(
            SYSTEM_CODEINTEGRITY_INFORMATION,
            (&raw mut ci).cast(),
            8,
            &raw mut ret,
        )
    };
    if status >= 0 {
        report.ci_options = Some(ci.options);
        report.ci_enabled = Some((ci.options & 0x0001) != 0);
        report.testsigning_enabled = Some((ci.options & 0x0002) != 0);
        report.ci_debug_enabled = Some((ci.options & 0x0080) != 0);
        report.hvci_enabled = Some((ci.options & 0x0400) != 0);
    }
}

#[cfg(windows)]
fn query_isolated_user_mode(report: &mut SystemReport) {
    const SYSTEM_ISOLATED_USER_MODE_INFORMATION: u32 = 0xA5;
    let mut buf = [0u8; 32];
    let mut ret = 0u32;
    // SAFETY: `buf` is a valid 32-byte output buffer for class `0xA5`.
    let status = unsafe {
        NtQuerySystemInformation(
            SYSTEM_ISOLATED_USER_MODE_INFORMATION,
            buf.as_mut_ptr().cast(),
            32,
            &raw mut ret,
        )
    };
    if status >= 0 && ret >= 2 {
        report.secure_kernel_running = Some(buf[0] != 0);
        if buf[1] != 0 {
            report.hvci_enabled = Some(true);
        }
    }
}

#[cfg(windows)]
fn query_dma_guard(report: &mut SystemReport) {
    const SYSTEM_DMA_GUARD_POLICY_INFORMATION: u32 = 0xCE;
    let mut enabled = 0u8;
    let mut ret = 0u32;
    // SAFETY: `enabled` is a valid 1-byte output buffer for class `0xCE`.
    let status = unsafe {
        NtQuerySystemInformation(
            SYSTEM_DMA_GUARD_POLICY_INFORMATION,
            (&raw mut enabled).cast(),
            1,
            &raw mut ret,
        )
    };
    if status >= 0 {
        report.dma_guard_enabled = Some(enabled != 0);
    }
}
