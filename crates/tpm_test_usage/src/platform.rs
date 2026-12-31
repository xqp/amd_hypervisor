//! Host shims for the kernel primitives the reference stack calls directly.
//!
//! Each function sits at the same point in the flow as its kernel
//! counterpart and issues the closest user-mode WinAPI call:
//!
//! * `ZwCreateFile` on `\Device\Tcm` / `\Device\Tpm` -> `CreateFileW` on the
//!   DOS-device equivalents (`tpm2_open`).
//! * `ZwDeviceIoControlFile` with `IOCTL_TPM_SUBMIT_COMMAND` ->
//!   `DeviceIoControl` (`tpm2_submit_command`).
//! * `ZwOpenKey` / `ZwQueryValueKey` (the PPI probe) -> `RegOpenKeyExW` /
//!   `RegQueryValueExW` (the registry helpers below; the probe itself lives in
//!   `ek`).
//! * `KeQueryInterruptTime` -> `QueryPerformanceCounter` scaled to 100 ns units
//!   (`qpc_now_100ns`).
//! * `KeAcquireSpinLock` / `KeReleaseSpinLock` -> `SpinLock`.
//! * The heartbeat canary cells at fixed kernel VAs -> static `AtomicU64` cells
//!   with the same XOR-in semantics (`canary_feed`).
//! * `KeGetCurrentIrql` / `KeAreAllApcsDisabled` guards -> shims that always
//!   hold in user mode.
//!
//! Reference defects carried over and disclosed:
//!
//! * The §5 blob bytes as captured do not decode to the documented plaintext
//!   under XOR 0x5A (e.g. `emit_driver_root`'s blob yields `<Drvavc`, not
//!   `\Driver`) — a capture artifact of the reference. The blobs here are
//!   re-derived from the documented plaintext so the emitters yield the paths
//!   the reference documents; the mechanism (blob -> XOR 0x5A -> wide string)
//!   is unchanged.
//! * The kernel `STATUS_PENDING` branch of `tpm2_submit_command` never consumed
//!   its timeout variable (dead code in the reference), and user-mode
//!   `DeviceIoControl` is synchronous, so the host path has no wait stage.
//! * `vgk::susp::accumulate` and `vgk::evidence::push_packet` ship only as
//!   declarations in the reference; the shims in the `susp` and `evidence`
//!   modules below keep their observable structure.

use core::{
    cell::UnsafeCell,
    ffi::c_void,
    sync::atomic::{fence, AtomicBool, AtomicU64, Ordering},
};

use crate::{
    foundation::{EkRecord, IOCTL_TPM_SUBMIT_COMMAND},
    sha::bcrypt_sha256_block,
    status::NtStatus,
};

#[allow(
    non_snake_case,
    reason = "these are kernel32 export names and must link verbatim"
)]
#[link(name = "kernel32")]
extern "system" {
    fn CreateFileW(
        lp_file_name: *const u16,
        dw_desired_access: u32,
        lp_security_attributes: *const c_void,
        dw_creation_disposition: u32,
        dw_flags_and_attributes: u32,
        h_template_file: PlatformHandle,
    ) -> PlatformHandle;

    fn DeviceIoControl(
        h_device: PlatformHandle,
        dw_io_control_code: u32,
        lp_in_buffer: *const c_void,
        n_in_buffer_size: u32,
        lp_out_buffer: *mut c_void,
        n_out_buffer_size: u32,
        lp_bytes_returned: *mut u32,
        lp_overlapped: *const c_void,
    ) -> i32;

    fn QueryPerformanceCounter(lp_performance_count: *mut i64) -> i32;

    fn QueryPerformanceFrequency(lp_frequency: *mut i64) -> i32;

    fn GetLastError() -> u32;

    fn CloseHandle(h_object: PlatformHandle) -> i32;
}

#[allow(
    non_snake_case,
    reason = "these are advapi32 export names and must link verbatim"
)]
#[link(name = "advapi32")]
extern "system" {
    fn RegOpenKeyExW(
        h_key: HKEY,
        lp_sub_key: *const u16,
        ul_options: u32,
        sam_desired: u32,
        phk_result: *mut HKEY,
    ) -> i32;

    fn RegQueryValueExW(
        h_key: HKEY,
        lp_value_name: *const u16,
        lp_reserved: *const u16,
        lp_type: *mut u32,
        lp_data: *mut u8,
        lpcb_data: *mut u32,
    ) -> i32;

    fn RegCloseKey(h_key: HKEY) -> i32;

    fn OpenSCManagerW(
        lp_database_name: *const u16,
        lp_machine_name: *const u16,
        dw_desired_access: u32,
    ) -> PlatformHandle;

    fn OpenServiceW(
        h_s_c_manager: PlatformHandle,
        lp_service_name: *const u16,
        dw_desired_access: u32,
    ) -> PlatformHandle;

    fn QueryServiceStatusEx(
        h_service: PlatformHandle,
        info_class_level: u32,
        lp_buffer: *mut u8,
        cb_buffer_size: u32,
        pcb_bytes_needed: *mut u32,
    ) -> i32;

    fn CloseServiceHandle(h_s_c_object: PlatformHandle) -> i32;
}

/// Kernel/Win32 `HANDLE` width.
pub type PlatformHandle = isize;
/// Registry key handle (`HKEY` is a pointer-width opaque handle).
pub type HKEY = isize;

/// `INVALID_HANDLE_VALUE` as returned by `CreateFileW`.
pub const INVALID_HANDLE_VALUE: PlatformHandle = -1;
/// `HKEY_LOCAL_MACHINE` (0x80000002).
pub const HKEY_LOCAL_MACHINE: HKEY = -2147483646;
/// `KEY_READ` (STANDARD_RIGHTS_READ | QUERY_VALUE | ENUMERATE_SUB_KEYS |
/// NOTIFY).
pub const KEY_READ: u32 = 0x0002_0019;
/// `REG_DWORD`.
pub const REG_DWORD: u32 = 4;
/// `GENERIC_READ`.
pub const GENERIC_READ: u32 = 0x8000_0000;
/// `GENERIC_WRITE`.
pub const GENERIC_WRITE: u32 = 0x4000_0000;
/// `SYNCHRONIZE`.
pub const SYNCHRONIZE: u32 = 0x0010_0000;
/// `OPEN_EXISTING`.
pub const OPEN_EXISTING: u32 = 3;
/// `FILE_ATTRIBUTE_NORMAL`.
pub const FILE_ATTRIBUTE_NORMAL: u32 = 0x0000_0080;
/// `SC_MANAGER_CONNECT`.
pub const SC_MANAGER_CONNECT: u32 = 0x0000_0001;
/// `SERVICE_QUERY_STATUS`.
pub const SERVICE_QUERY_STATUS: u32 = 0x0000_0004;
/// `SERVICE_STOPPED`.
pub const SERVICE_STOPPED: u32 = 0x0000_0001;
/// `SC_STATUS_PROCESS_INFO`.
pub const SC_STATUS_PROCESS_INFO: u32 = 0;

// Win32 error codes the NTSTATUS mapping below recognises.
const ERROR_INVALID_FUNCTION: u32 = 1;
const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_PATH_NOT_FOUND: u32 = 3;
const ERROR_ACCESS_DENIED: u32 = 5;
const ERROR_OUT_OF_MEMORY: u32 = 8;
const ERROR_NO_SYSTEM_RESOURCES: u32 = 14;

/// The XOR key the reference uses to reveal its device and registry path
/// literals.
const XOR_KEY: u8 = 0x5A;

// Re-derived blobs: plaintext XOR 0x5A, so `xor_decode_wide` recovers the
// documented path. See the module doc for why the reference's captured
// bytes were not used.
const DEVICE_TCM_BLOB: [u8; 11] = [
    0x06, 0x1E, 0x3F, 0x2C, 0x33, 0x39, 0x3F, 0x06, 0x0E, 0x39, 0x37,
]; // "\Device\Tcm"
const DEVICE_TPM_BLOB: [u8; 11] = [
    0x06, 0x1E, 0x3F, 0x2C, 0x33, 0x39, 0x3F, 0x06, 0x0E, 0x2A, 0x37,
]; // "\Device\Tpm"
const DOSDEV_TPM_BLOB: [u8; 7] = [0x06, 0x65, 0x65, 0x06, 0x0E, 0x0A, 0x17]; // "\??\TPM"
const DRIVER_ROOT_BLOB: [u8; 7] = [0x06, 0x1E, 0x28, 0x33, 0x2C, 0x3F, 0x28]; // "\Driver"

const REG_TPM_ROOT_LITERAL: &str = "\\Registry\\Machine\\SOFTWARE\\Microsoft\\Tpm";
const REG_TPM_WBCL_ROOT_LITERAL: &str =
    "\\Registry\\Machine\\System\\CurrentControlSet\\Control\\TPM";

/// UTF-16 encoding of `s` with a trailing NUL, as the wide-string APIs
/// expect.
#[must_use]
pub fn wide_nul(s: &str) -> Vec<u16> {
    let mut v: Vec<u16> = s.encode_utf16().collect();
    v.push(0);
    v
}

/// Decodes an obfuscated blob with XOR 0x5A and NUL-terminates it, mirroring
/// the reference's `emit_*` helpers.
fn xor_decode_wide(blob: &[u8]) -> Vec<u16> {
    let mut v: Vec<u16> = blob.iter().map(|&b| (b ^ XOR_KEY) as u16).collect();
    v.push(0);
    v
}

/// Reveals `\Device\Tcm` (the reference's primary TPM device path).
#[must_use]
pub fn emit_device_tcm() -> Vec<u16> {
    xor_decode_wide(&DEVICE_TCM_BLOB)
}

/// Reveals `\Device\Tpm` (the TPM 1.2 legacy fallback path).
#[must_use]
pub fn emit_device_tpm() -> Vec<u16> {
    xor_decode_wide(&DEVICE_TPM_BLOB)
}

/// Reveals `\??\TPM` (the DOS-device variant).
#[must_use]
pub fn emit_dosdev_tpm() -> Vec<u16> {
    xor_decode_wide(&DOSDEV_TPM_BLOB)
}

/// Reveals `\Driver` (the object directory the reference's driver check
/// enumerates).
#[must_use]
pub fn emit_driver_root() -> Vec<u16> {
    xor_decode_wide(&DRIVER_ROOT_BLOB)
}

/// Builds the kernel registry path `\Registry\Machine\SOFTWARE\Microsoft\Tpm`.
#[must_use]
pub fn emit_reg_tpm_root() -> Vec<u16> {
    wide_nul(REG_TPM_ROOT_LITERAL)
}

/// Builds the kernel registry path of the (removed) WBCL log location root,
/// `\Registry\Machine\System\CurrentControlSet\Control\TPM`.
#[must_use]
pub fn emit_reg_tpm_wbcl_root() -> Vec<u16> {
    wide_nul(REG_TPM_WBCL_ROOT_LITERAL)
}

/// Maps a kernel object path `\Device\X` to its user-mode DOS-device form
/// `\\.\X`; anything else passes through unchanged.
#[must_use]
pub fn kernel_path_to_dos(path: &[u16]) -> Vec<u16> {
    const BACKSLASH: u16 = 0x5C;
    const DOT: u16 = 0x2E;
    if path.first() == Some(&BACKSLASH) {
        if let Some(pos) = path[1..].iter().position(|&c| c == BACKSLASH) {
            let mut out: Vec<u16> = vec![BACKSLASH, BACKSLASH, DOT, BACKSLASH];
            // Skip the `\Device` segment and its delimiter.
            out.extend_from_slice(&path[pos + 2..]);
            return out;
        }
    }
    path.to_vec()
}

/// Test-and-set spin lock, the host stand-in for the reference's
/// `KeAcquireSpinLock` / `KeReleaseSpinLock` pairs around the EK cache and
/// history globals.
pub struct SpinLock<T> {
    locked: AtomicBool,
    value: UnsafeCell<T>,
}

// SAFETY: the lock serialises all access to `value`; `T` itself is never
// moved across threads by the lock, so `Send` is all that is required.
unsafe impl<T: Send> Sync for SpinLock<T> {}

impl<T> SpinLock<T> {
    /// Wraps `value` in a new unlocked lock.
    pub const fn new(value: T) -> Self {
        Self {
            locked: AtomicBool::new(false),
            value: UnsafeCell::new(value),
        }
    }

    /// Acquires the lock, spinning until it is free, and returns the guard
    /// that releases it on drop.
    pub fn acquire(&self) -> SpinGuard<'_, T> {
        while self
            .locked
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        SpinGuard { lock: self }
    }

    /// Acquires the lock, runs `f` with exclusive access to the value, and
    /// releases the lock when `f` returns.
    pub fn with<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
        let mut guard = self.acquire();
        f(guard.value())
    }
}

impl<T: Default> Default for SpinLock<T> {
    fn default() -> Self {
        Self::new(T::default())
    }
}

/// Exclusive holder of a [`SpinLock`]; releases the lock on drop.
pub struct SpinGuard<'a, T> {
    lock: &'a SpinLock<T>,
}

impl<T> SpinGuard<'_, T> {
    /// Exclusive access to the locked value.
    pub fn value(&mut self) -> &mut T {
        // SAFETY: the caller holds the guard, so no other thread can observe
        // or mutate `value` concurrently.
        unsafe { &mut *self.lock.value.get() }
    }
}

impl<T> Drop for SpinGuard<'_, T> {
    fn drop(&mut self) {
        self.lock.locked.store(false, Ordering::Release);
    }
}

/// Current timestamp in 100 ns units — the unit `KeQueryInterruptTime`
/// reports and the unit `kEkRecheckIntervalQpc100ns` counts, so interval
/// comparisons keep their reference semantics. Returns 0 if the QPC is
/// unavailable.
#[must_use]
pub fn qpc_now_100ns() -> u64 {
    // SAFETY: both calls write through pointers to stack locals of this
    // frame; the FFI contract only requires valid, aligned pointers.
    unsafe {
        let mut freq: i64 = 0;
        let mut count: i64 = 0;
        if QueryPerformanceFrequency(&mut freq) == 0 || freq <= 0 {
            return 0;
        }
        if QueryPerformanceCounter(&mut count) == 0 {
            return 0;
        }
        ((count as i128) * 10_000_000 / (freq as i128)) as u64
    }
}

/// Host stand-in for the heartbeat canary cells. The reference XORs evidence
/// into fixed kernel virtual addresses `0xFFFFF8013ADFD068` /
/// `0xFFFFF8013ADFD070`; user mode cannot touch kernel VAs, so the cells
/// live in statics with the same XOR-in semantics.
static CANARY_CELL_A: AtomicU64 = AtomicU64::new(0);
static CANARY_CELL_B: AtomicU64 = AtomicU64::new(0);

/// XORs the first 16 bytes of `wire_digest` into the two canary cells, then
/// a full fence in place of the reference's `KeMemoryBarrier` so the next
/// observation on another thread sees the update.
pub fn canary_feed(wire_digest: &[u8; 32]) {
    let mut low = 0u64;
    let mut high = 0u64;
    for i in 0..8 {
        low |= (wire_digest[i] as u64) << (i * 8);
        high |= (wire_digest[i + 8] as u64) << (i * 8);
    }
    CANARY_CELL_A.fetch_xor(low, Ordering::Relaxed);
    CANARY_CELL_B.fetch_xor(high, Ordering::Relaxed);
    fence(Ordering::SeqCst);
}

/// Current contents of the two canary cells (for tests and diagnostics).
#[must_use]
pub fn canary_cells() -> (u64, u64) {
    (
        CANARY_CELL_A.load(Ordering::Relaxed),
        CANARY_CELL_B.load(Ordering::Relaxed),
    )
}

/// Cumulative SHA-256 over every TPM wire byte:
/// `new_digest = SHA256(old_digest || bytes)`, fed to the TPM in chunks of
/// at most 512 bytes, then handed to [`canary_feed`]. `bytes` empty is the
/// reference's null/zero-length guard and yields `STATUS_INVALID_PARAMETER`.
pub fn update_wire_digest(rec: &mut EkRecord, bytes: &[u8]) -> NtStatus {
    if bytes.is_empty() {
        return NtStatus::INVALID_PARAMETER;
    }
    let mut buffer = [0u8; 32 + 512];
    buffer[..32].copy_from_slice(&rec.wire_digest);
    let mut offset = 0usize;
    while offset < bytes.len() {
        let chunk = core::cmp::min(512, bytes.len() - offset);
        buffer[32..32 + chunk].copy_from_slice(&bytes[offset..offset + chunk]);
        let s = bcrypt_sha256_block(&buffer[..32 + chunk], &mut rec.wire_digest);
        if !s.is_ok() {
            return s;
        }
        buffer[..32].copy_from_slice(&rec.wire_digest);
        offset += chunk;
    }
    canary_feed(&rec.wire_digest);
    NtStatus::SUCCESS
}

/// Packed TPM 2.0 header size on the wire (tag 2 + size 4 + code 4). The
/// reference gates on `cmd_len < sizeof(TPM2_HEADER)`; its C header carries
/// alignment padding, so the wire size is spelled out here.
const TPM2_HEADER_WIRE_SIZE: usize = 10;

/// Maps the last Win32 error to the `NtStatus` the reference would have
/// received from the equivalent `Zw*` call. Unmapped errors collapse to
/// `STATUS_DEVICE_NOT_READY`, the status the TPM path reports when no device
/// answered.
fn last_error_to_status() -> NtStatus {
    // SAFETY: GetLastError takes no arguments; the return value is a plain
    // code.
    let err = unsafe { GetLastError() };
    match err {
        ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => NtStatus::OBJECT_NAME_NOT_FOUND,
        ERROR_ACCESS_DENIED => NtStatus::ACCESS_DENIED,
        ERROR_INVALID_FUNCTION => NtStatus::NOT_SUPPORTED,
        ERROR_OUT_OF_MEMORY | ERROR_NO_SYSTEM_RESOURCES => NtStatus::INSUFFICIENT_RESOURCES,
        _ => NtStatus::DEVICE_NOT_READY,
    }
}

/// Opens the TPM device: the reference `ZwCreateFile`s `\Device\Tcm` and
/// falls back to `\Device\Tpm`; the host `CreateFileW`s the DOS-device
/// equivalents in the same order. Returns `(status, handle)`; on failure the
/// handle is `INVALID_HANDLE_VALUE`.
pub fn tpm2_open() -> (NtStatus, PlatformHandle) {
    for blob in [emit_device_tcm(), emit_device_tpm()] {
        let mut name = kernel_path_to_dos(&blob);
        name.push(0);
        // SAFETY: `name` is a NUL-terminated wide buffer that lives until
        // the call returns; the remaining arguments are constants or null.
        let handle = unsafe {
            CreateFileW(
                name.as_ptr(),
                GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE,
                core::ptr::null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                0,
            )
        };
        if handle != INVALID_HANDLE_VALUE {
            return (NtStatus::SUCCESS, handle);
        }
    }
    (last_error_to_status(), INVALID_HANDLE_VALUE)
}

/// Transport abstraction for submitting raw TPM 2.0 command frames.
///
/// The Win32 host path implements this via `DeviceIoControl`
/// (`IOCTL_TPM_SUBMIT_COMMAND`), while integration tests plug in the virtual
/// TPM engine directly with zero change to the protocol or validation branches.
pub trait TpmTransport {
    /// Submits `cmd` and writes the response into `rsp`, returning
    /// `(status, bytes_used)`.
    fn submit(&mut self, cmd: &[u8], rsp: &mut [u8]) -> (NtStatus, u32);
}

/// Win32 `HANDLE`-backed [`TpmTransport`] forwarding to
/// [`tpm2_submit_command`].
pub struct Win32TpmTransport {
    /// Open TPM device handle from [`tpm2_open`].
    pub handle: PlatformHandle,
}

impl TpmTransport for Win32TpmTransport {
    fn submit(&mut self, cmd: &[u8], rsp: &mut [u8]) -> (NtStatus, u32) {
        tpm2_submit_command(self.handle, cmd, rsp)
    }
}

/// Submits a raw TPM command through `IOCTL_TPM_SUBMIT_COMMAND`. The
/// user-mode call is synchronous, so the reference's `STATUS_PENDING` wait
/// stage (whose timeout it never consumed) has no host counterpart. Returns
/// `(status, bytes_used)`; `rsp` receives the response.
pub fn tpm2_submit_command(device: PlatformHandle, cmd: &[u8], rsp: &mut [u8]) -> (NtStatus, u32) {
    if device == INVALID_HANDLE_VALUE
        || device == 0
        || cmd.len() < TPM2_HEADER_WIRE_SIZE
        || rsp.is_empty()
    {
        return (NtStatus::INVALID_PARAMETER, 0);
    }
    let mut used = 0u32;
    // SAFETY: `cmd` and `rsp` are valid buffers for their declared lengths;
    // `lp_overlapped` is null, which makes the call synchronous.
    let ok = unsafe {
        DeviceIoControl(
            device,
            IOCTL_TPM_SUBMIT_COMMAND,
            cmd.as_ptr().cast(),
            cmd.len() as u32,
            rsp.as_mut_ptr().cast(),
            rsp.len() as u32,
            &mut used,
            core::ptr::null(),
        )
    };
    if ok != 0 {
        (NtStatus::SUCCESS, used)
    } else {
        (last_error_to_status(), 0)
    }
}

/// User-mode twin of `ZwClose`. The reference's `tpm2_close` body was never
/// recovered; the host closes TPM handles with `CloseHandle`.
pub fn platform_close(handle: PlatformHandle) {
    if handle == INVALID_HANDLE_VALUE || handle == 0 {
        return;
    }
    // SAFETY: `handle` was returned by CreateFileW (or a service open) and
    // has not been closed yet.
    let _ = unsafe { CloseHandle(handle) };
}

/// Opens `name` under `parent` for reading. Returns `None` when the key does
/// not exist or cannot be opened; the caller closes the handle with
/// [`reg_close_key`].
pub fn reg_open_key_read(parent: HKEY, name: &[u16]) -> Option<HKEY> {
    let mut key: HKEY = 0;
    // SAFETY: `name` is a NUL-terminated wide buffer that lives until the
    // call returns.
    let rc = unsafe { RegOpenKeyExW(parent, name.as_ptr(), 0, KEY_READ, &mut key) };
    if rc == 0 {
        Some(key)
    } else {
        None
    }
}

/// Opens `name` under `HKEY_LOCAL_MACHINE` for reading.
#[must_use]
pub fn reg_open_hklm_read(name: &[u16]) -> Option<HKEY> {
    reg_open_key_read(HKEY_LOCAL_MACHINE, name)
}

/// Queries `name` under `key` as a `REG_DWORD`. Returns `None` when the
/// value is missing, of another type, or smaller than 4 bytes.
#[must_use]
pub fn reg_query_dword(key: HKEY, name: &[u16]) -> Option<u32> {
    let mut data = [0u8; 4];
    let mut ty = 0u32;
    let mut len = 4u32;
    // SAFETY: `name` is NUL-terminated; `data` is 4 bytes as declared by
    // `len`.
    let rc = unsafe {
        RegQueryValueExW(
            key,
            name.as_ptr(),
            core::ptr::null(),
            &mut ty,
            data.as_mut_ptr(),
            &mut len,
        )
    };
    if rc == 0 && ty == REG_DWORD && len >= 4 {
        Some(u32::from_le_bytes(data))
    } else {
        None
    }
}

/// Closes a registry key handle.
pub fn reg_close_key(key: HKEY) {
    // SAFETY: `key` was returned by RegOpenKeyExW and has not been closed.
    let _ = unsafe { RegCloseKey(key) };
}

/// The fixed part of `SERVICE_STATUS` the host check reads.
#[derive(Default)]
#[repr(C)]
struct ServiceStatus {
    service_type: u32,
    current_state: u32,
    controls_accepted: u32,
    win32_exit_code: u32,
    service_specific_error: u32,
    check_point: u32,
    wait_hint: u32,
}

fn query_service_state_inner(scm: PlatformHandle, service_name: &[u16]) -> Option<u32> {
    // SAFETY: `service_name` is a NUL-terminated wide buffer that lives
    // until the call returns.
    let svc = unsafe { OpenServiceW(scm, service_name.as_ptr(), SERVICE_QUERY_STATUS) };
    if svc == 0 || svc == INVALID_HANDLE_VALUE {
        return None;
    }
    let mut status = ServiceStatus::default();
    let mut needed = 0u32;
    // SAFETY: the status buffer is at least `size_of::<ServiceStatus>()`
    // bytes and lives until the call returns.
    let ok = unsafe {
        QueryServiceStatusEx(
            svc,
            SC_STATUS_PROCESS_INFO,
            core::ptr::addr_of_mut!(status).cast(),
            core::mem::size_of::<ServiceStatus>() as u32,
            &mut needed,
        )
    };
    // SAFETY: `svc` came from the open above and has not been closed.
    let _ = unsafe { CloseServiceHandle(svc) };
    if ok != 0 {
        Some(status.current_state)
    } else {
        None
    }
}

/// `dwCurrentState` of the named service, or `None` when it cannot be
/// queried. Host stand-in for the reference's `\Driver` object-directory
/// enumeration in `has_tpm_driver_loaded`: a loaded kernel driver appears
/// here as a service whose current state is not `SERVICE_STOPPED`.
#[must_use]
pub fn query_service_current_state(service_name: &[u16]) -> Option<u32> {
    // SAFETY: the null database and machine names select the local machine.
    let scm = unsafe { OpenSCManagerW(core::ptr::null(), core::ptr::null(), SC_MANAGER_CONNECT) };
    if scm == 0 || scm == INVALID_HANDLE_VALUE {
        return None;
    }
    let state = query_service_state_inner(scm, service_name);
    // SAFETY: `scm` came from the open above and has not been closed.
    let _ = unsafe { CloseServiceHandle(scm) };
    state
}

/// Host stand-in for `vgk::susp::accumulate` (reference declarations only,
/// no recovered body): an OR-ed detection-bit field plus a summed magnitude,
/// which is the observable structure the call sites rely on.
pub mod susp {
    use core::sync::atomic::{AtomicU32, Ordering};

    static DETECTION_BITS: AtomicU32 = AtomicU32::new(0);
    static MAGNITUDE: AtomicU32 = AtomicU32::new(0);

    /// Accumulates one detection bit and its magnitude.
    pub fn accumulate(detection_bit: u32, magnitude: u32) {
        DETECTION_BITS.fetch_or(detection_bit, Ordering::Relaxed);
        MAGNITUDE.fetch_add(magnitude, Ordering::Relaxed);
    }

    /// Current `(bits, magnitude)` snapshot.
    #[must_use]
    pub fn snapshot() -> (u32, u32) {
        (
            DETECTION_BITS.load(Ordering::Relaxed),
            MAGNITUDE.load(Ordering::Relaxed),
        )
    }
}

/// Host stand-in for `vgk::evidence::push_packet` (reference declarations
/// only, no recovered body): keeps the most recent packet and a running
/// count, which is the observable structure the call sites rely on.
pub mod evidence {
    use core::sync::atomic::{AtomicU32, Ordering};

    use super::SpinLock;
    use crate::status::NtStatus;

    static LAST_PACKET: SpinLock<Option<(u32, Vec<u8>)>> = SpinLock::new(None);
    static PACKET_COUNT: AtomicU32 = AtomicU32::new(0);

    /// Stores `payload` under `tag` as the most recent evidence packet.
    pub fn push_packet(tag: u32, payload: &[u8]) -> NtStatus {
        PACKET_COUNT.fetch_add(1, Ordering::Relaxed);
        LAST_PACKET.with(|slot| *slot = Some((tag, payload.to_vec())));
        NtStatus::SUCCESS
    }

    /// The most recently pushed packet, if any.
    #[must_use]
    pub fn last_packet() -> Option<(u32, Vec<u8>)> {
        LAST_PACKET.with(|slot| slot.clone())
    }

    /// Total packets pushed since process start.
    #[must_use]
    pub fn count() -> u32 {
        PACKET_COUNT.load(Ordering::Relaxed)
    }
}

/// Host stand-in for the reference's `KeGetCurrentIrql() == PASSIVE_LEVEL`
/// guards: user-mode code never runs at an elevated IRQL, so the guard
/// always holds here.
#[must_use]
pub fn require_passive_level() -> bool {
    true
}

/// Host stand-in for `KeAreAllApcsDisabled()`: user mode never disables
/// APCs, so the reference's gate always passes here.
#[must_use]
pub fn apcs_enabled() -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    fn wide_with_nul(s: &str) -> Vec<u16> {
        let mut v = wide(s);
        v.push(0);
        v
    }

    #[test]
    fn emitters_decode_to_documented_paths() {
        assert_eq!(emit_device_tcm(), wide_with_nul("\\Device\\Tcm"));
        assert_eq!(emit_device_tpm(), wide_with_nul("\\Device\\Tpm"));
        assert_eq!(emit_dosdev_tpm(), wide_with_nul("\\??\\TPM"));
        assert_eq!(emit_driver_root(), wide_with_nul("\\Driver"));
        assert_eq!(
            emit_reg_tpm_root(),
            wide_with_nul("\\Registry\\Machine\\SOFTWARE\\Microsoft\\Tpm")
        );
        assert_eq!(
            emit_reg_tpm_wbcl_root(),
            wide_with_nul("\\Registry\\Machine\\System\\CurrentControlSet\\Control\\TPM")
        );
    }

    #[test]
    fn kernel_path_maps_to_dos_device() {
        let dos = kernel_path_to_dos(&emit_device_tpm());
        assert_eq!(dos, wide_with_nul("\\\\.\\Tpm"));
        // Non-kernel paths pass through unchanged.
        let plain = wide("something");
        assert_eq!(kernel_path_to_dos(&plain), plain);
    }

    #[test]
    fn canary_feed_xors_first_16_bytes() {
        let (a0, b0) = canary_cells();
        let mut digest = [0u8; 32];
        digest[0] = 0xFF;
        digest[8] = 0x01;
        canary_feed(&digest);
        let (a1, b1) = canary_cells();
        assert_eq!(a1, a0 ^ 0xFF);
        assert_eq!(b1, b0 ^ 0x01);
    }

    #[test]
    fn update_wire_digest_chains_and_chunks() {
        let mut rec = EkRecord::default();
        assert_eq!(
            update_wire_digest(&mut rec, b""),
            NtStatus::INVALID_PARAMETER
        );

        // First update: SHA256(zeros || "abc").
        let mut expect = [0u8; 32];
        let mut buf = [0u8; 35];
        buf[32..].copy_from_slice(b"abc");
        assert!(bcrypt_sha256_block(&buf, &mut expect).is_ok());
        assert!(update_wire_digest(&mut rec, b"abc").is_ok());
        assert_eq!(rec.wire_digest, expect);

        // Second update chains on the new digest: SHA256(digest || "de").
        let mut buf2 = [0u8; 34];
        buf2[..32].copy_from_slice(&expect);
        buf2[32..].copy_from_slice(b"de");
        let mut expect2 = [0u8; 32];
        assert!(bcrypt_sha256_block(&buf2, &mut expect2).is_ok());
        assert!(update_wire_digest(&mut rec, b"de").is_ok());
        assert_eq!(rec.wire_digest, expect2);

        // Multi-chunk input (600 bytes -> 512 + 88) chains per chunk.
        let mut rec2 = EkRecord::default();
        let data: Vec<u8> = (0..600u32).map(|i| (i & 0xFF) as u8).collect();
        let mut cursor = 0usize;
        let mut expect3 = [0u8; 32];
        while cursor < data.len() {
            let chunk = core::cmp::min(512, data.len() - cursor);
            let mut buf3 = [0u8; 32 + 512];
            buf3[..32].copy_from_slice(&expect3);
            buf3[32..32 + chunk].copy_from_slice(&data[cursor..cursor + chunk]);
            assert!(bcrypt_sha256_block(&buf3[..32 + chunk], &mut expect3).is_ok());
            cursor += chunk;
        }
        assert!(update_wire_digest(&mut rec2, &data).is_ok());
        assert_eq!(rec2.wire_digest, expect3);
    }

    #[test]
    fn qpc_is_positive_and_monotonic() {
        let t1 = qpc_now_100ns();
        let t2 = qpc_now_100ns();
        assert!(t1 > 0);
        assert!(t2 >= t1);
    }

    #[test]
    fn spin_lock_excludes_and_defaults() {
        let lock = SpinLock::new(0u32);
        lock.with(|v| *v += 41);
        lock.with(|v| *v += 1);
        assert_eq!(lock.with(|v| *v), 42);
        let defaulted: SpinLock<u64> = SpinLock::default();
        assert_eq!(defaulted.with(|v| *v), 0);
    }

    #[test]
    fn registry_and_service_lookups_fail_soft() {
        assert!(reg_open_hklm_read(&wide_nul("SOFTWARE\\VGKNoSuchKey\\Tpm")).is_none());
        assert!(query_service_current_state(&wide_nul("VGKNoSuchService")).is_none());
    }

    #[test]
    fn susp_and_evidence_shims_record_observations() {
        let (bits0, mag0) = susp::snapshot();
        susp::accumulate(0x0000_0100, 50);
        let (bits1, mag1) = susp::snapshot();
        assert_eq!(bits1 & 0x0000_0100, 0x0000_0100);
        assert!(bits1 >= bits0);
        assert!(mag1 >= mag0 + 50);

        let before = evidence::count();
        assert_eq!(
            evidence::push_packet(crate::foundation::EVIDENCE_TAG_HW_IDENTITY, b"payload"),
            NtStatus::SUCCESS
        );
        assert_eq!(evidence::count(), before + 1);
        assert_eq!(
            evidence::last_packet(),
            Some((
                crate::foundation::EVIDENCE_TAG_HW_IDENTITY,
                b"payload".to_vec()
            ))
        );
    }
}
