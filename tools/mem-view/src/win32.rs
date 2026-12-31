//! Windows process, memory-counter, and module enumeration.
//!
//! All raw Win32 FFI calls are confined to this module behind safe wrappers
//! with RAII handle cleanup. On non-Windows hosts the functions compile as
//! empty stubs so cross-platform clippy and tests continue to work.

use std::collections::BTreeMap;

/// Per-process metadata gathered from Win32 user-mode APIs.
#[derive(Clone, Debug, Default)]
pub struct WinProcessInfo {
    /// Executable base name (e.g. `"explorer.exe"`).
    pub name: String,
    /// Full Win32 image path when accessible.
    pub path: Option<String>,
    /// Parent process identifier.
    pub parent_pid: u32,
    /// Active thread count reported by the process snapshot.
    pub threads: u32,
    /// Current working set size in bytes
    /// (`PROCESS_MEMORY_COUNTERS_EX.WorkingSetSize`).
    pub working_set: Option<u64>,
    /// Peak working set size in bytes.
    pub peak_working_set: Option<u64>,
    /// Private committed bytes (`PROCESS_MEMORY_COUNTERS_EX.PrivateUsage`).
    pub private_bytes: Option<u64>,
    /// Pagefile usage in bytes.
    pub pagefile_usage: Option<u64>,
    /// Cumulative page fault count.
    pub page_faults: Option<u32>,
    /// `true` when `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` was denied
    /// (for example PPL / system-protected processes).
    pub access_denied: bool,
}

/// One loaded module (EXE or DLL) enumerated in a process.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModuleInfo {
    /// Module file name (e.g. `"ntdll.dll"`).
    pub name: String,
    /// Module base virtual address.
    pub base: u64,
    /// Size of the mapped image in bytes.
    pub size: u32,
}

/// Enumerates running processes and their memory counters via Win32 APIs.
#[cfg(windows)]
#[must_use]
pub fn enumerate_processes() -> BTreeMap<u64, WinProcessInfo> {
    use core::mem::{size_of, zeroed};

    use windows_sys::Win32::{
        Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE},
        System::{
            Diagnostics::ToolHelp::{
                CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
                TH32CS_SNAPPROCESS,
            },
            ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS_EX},
            Threading::{
                OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
            },
        },
    };

    struct HandleGuard(HANDLE);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                // SAFETY: `self.0` is a valid Win32 handle owned exclusively by this guard.
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    let mut out = BTreeMap::new();
    // SAFETY: `CreateToolhelp32Snapshot` with `TH32CS_SNAPPROCESS` and PID 0 takes
    // no pointers.
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap.is_null() || snap == INVALID_HANDLE_VALUE {
        return out;
    }
    let _snap_guard = HandleGuard(snap);

    // SAFETY: `PROCESSENTRY32W` is a plain C struct where all-zeroes is valid once
    // `dwSize` is set.
    let mut entry: PROCESSENTRY32W = unsafe { zeroed() };
    entry.dwSize = u32::try_from(size_of::<PROCESSENTRY32W>()).unwrap_or(0);

    // SAFETY: `snap` is a valid snapshot handle and `entry` has `dwSize`
    // initialized.
    let mut ok = unsafe { Process32FirstW(snap, &raw mut entry) } != 0;
    while ok {
        let pid = entry.th32ProcessID;
        let name = utf16_z_to_string(&entry.szExeFile);
        let mut info = WinProcessInfo {
            name,
            parent_pid: entry.th32ParentProcessID,
            threads: entry.cntThreads,
            ..WinProcessInfo::default()
        };

        if pid != 0 {
            // SAFETY: `OpenProcess` with `PROCESS_QUERY_LIMITED_INFORMATION` is side-effect
            // free.
            let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
            if handle.is_null() {
                info.access_denied = true;
            } else {
                let _proc_guard = HandleGuard(handle);

                // SAFETY: `PROCESS_MEMORY_COUNTERS_EX` is a plain C struct.
                let mut counters: PROCESS_MEMORY_COUNTERS_EX = unsafe { zeroed() };
                let cb = u32::try_from(size_of::<PROCESS_MEMORY_COUNTERS_EX>()).unwrap_or(0);
                counters.cb = cb;
                // SAFETY: `handle` is valid and `counters` is sized with `cb` matching
                // `PROCESS_MEMORY_COUNTERS_EX`.
                let got_mem =
                    unsafe { K32GetProcessMemoryInfo(handle, (&raw mut counters).cast(), cb) } != 0;
                if got_mem {
                    info.working_set = Some(counters.WorkingSetSize as u64);
                    info.peak_working_set = Some(counters.PeakWorkingSetSize as u64);
                    info.private_bytes = Some(counters.PrivateUsage as u64);
                    info.pagefile_usage = Some(counters.PagefileUsage as u64);
                    info.page_faults = Some(counters.PageFaultCount);
                }

                let mut path_buf = [0_u16; 1024];
                let mut path_len = u32::try_from(path_buf.len()).unwrap_or(0);
                // SAFETY: `handle` is valid and `path_buf` has capacity `path_len` UTF-16 code
                // units.
                let got_path = unsafe {
                    QueryFullProcessImageNameW(handle, 0, path_buf.as_mut_ptr(), &raw mut path_len)
                } != 0;
                if got_path && path_len > 0 {
                    let len = usize::try_from(path_len).unwrap_or(0).min(path_buf.len());
                    info.path = Some(String::from_utf16_lossy(&path_buf[..len]));
                }
            }
        }

        out.insert(u64::from(pid), info);

        // SAFETY: `snap` is valid and `entry` has `dwSize` initialized.
        ok = unsafe { Process32NextW(snap, &raw mut entry) } != 0;
    }

    out
}

/// Non-Windows stub returning an empty process map.
#[cfg(not(windows))]
#[must_use]
pub fn enumerate_processes() -> BTreeMap<u64, WinProcessInfo> {
    BTreeMap::new()
}

/// Enumerates loaded modules for `pid` via Toolhelp32 when accessible.
#[cfg(windows)]
#[must_use]
pub fn enumerate_modules(pid: u32) -> Vec<ModuleInfo> {
    use core::mem::{size_of, zeroed};

    use windows_sys::Win32::{
        Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE},
        System::Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, MODULEENTRY32W, Module32FirstW, Module32NextW,
            TH32CS_SNAPMODULE, TH32CS_SNAPMODULE32,
        },
    };

    struct HandleGuard(HANDLE);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                // SAFETY: `self.0` is a valid Win32 handle owned exclusively by this guard.
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    let mut out = Vec::new();
    if pid == 0 {
        return out;
    }
    // SAFETY: `CreateToolhelp32Snapshot` takes only flags and a PID.
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid) };
    if snap.is_null() || snap == INVALID_HANDLE_VALUE {
        return out;
    }
    let _snap_guard = HandleGuard(snap);

    // SAFETY: `MODULEENTRY32W` is a plain C struct where all-zeroes is valid once
    // `dwSize` is set.
    let mut entry: MODULEENTRY32W = unsafe { zeroed() };
    entry.dwSize = u32::try_from(size_of::<MODULEENTRY32W>()).unwrap_or(0);

    // SAFETY: `snap` is valid and `entry.dwSize` is initialized.
    let mut ok = unsafe { Module32FirstW(snap, &raw mut entry) } != 0;
    while ok {
        out.push(ModuleInfo {
            name: utf16_z_to_string(&entry.szModule),
            base: entry.modBaseAddr as u64,
            size: entry.modBaseSize,
        });
        // SAFETY: `snap` is valid and `entry.dwSize` is initialized.
        ok = unsafe { Module32NextW(snap, &raw mut entry) } != 0;
    }

    out.sort_by_key(|m| m.base);
    out
}

/// Non-Windows stub returning no modules.
#[cfg(not(windows))]
#[must_use]
pub fn enumerate_modules(_pid: u32) -> Vec<ModuleInfo> {
    Vec::new()
}

/// Converts a NUL-terminated UTF-16 fixed buffer into a Rust `String`.
#[cfg(windows)]
fn utf16_z_to_string(buf: &[u16]) -> String {
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..len])
}
