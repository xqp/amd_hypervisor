//! Hypervisor memory-reading backend, process table merge, and PE/hex helpers.

use std::collections::BTreeMap;

use hypercall::{
    ADDRESS_SPACES, Answer, Dump, MemorySpace, NtosDump, NtosLevel, NtosProcess, Status,
};

use crate::win32::{self, ModuleInfo, WinProcessInfo};

/// Snapshot of hypervisor `ntos` tracking status.
#[derive(Clone, Debug, Default)]
pub struct HypervisorStatus {
    /// Whether hypercalls are enabled (`false` with `--no-hypervisor`).
    pub enabled: bool,
    /// Human-readable status summary shown in the top bar.
    pub summary: String,
    /// Whether `ntos` tracking is currently active.
    pub tracking: bool,
}

/// Merged process record combining hypervisor `ntos` data and Win32 metrics.
#[derive(Clone, Debug)]
pub struct ProcessEntry {
    /// Process identifier (PID).
    pub pid: u64,
    /// Display name from Win32 or fallback `PID <n>`.
    pub name: String,
    /// Full image path when Win32 could query it.
    pub path: Option<String>,
    /// Primary image base virtual address (`SectionBaseAddress`).
    pub image_base: u64,
    /// Kernel `_EPROCESS` virtual address reported by `ntos`, or zero.
    pub eprocess: u64,
    /// Observed `CR3` roots (most recent first, zero when unused).
    pub cr3s: [u64; ADDRESS_SPACES],
    /// Number of `CR3` switches observed by the hypervisor.
    pub switches: u64,
    /// Current working set in bytes (Win32).
    pub working_set: Option<u64>,
    /// Peak working set in bytes (Win32).
    pub peak_working_set: Option<u64>,
    /// Private committed bytes (Win32).
    pub private_bytes: Option<u64>,
    /// Pagefile usage in bytes (Win32).
    pub pagefile_usage: Option<u64>,
    /// Cumulative page faults (Win32).
    pub page_faults: Option<u32>,
    /// Active thread count (Win32).
    pub threads: Option<u32>,
    /// Parent PID (Win32).
    pub parent_pid: Option<u32>,
    /// Whether the process appeared in `ntos_dump`.
    pub in_hypervisor: bool,
    /// Whether Win32 `OpenProcess` was denied (e.g. PPL / system process).
    pub protected: bool,
}

impl ProcessEntry {
    /// Primary non-zero `CR3` for this process, if known.
    #[must_use]
    pub const fn primary_cr3(&self) -> u64 {
        if self.cr3s[0] != 0 {
            self.cr3s[0]
        } else {
            self.cr3s[1]
        }
    }

    /// All non-zero `CR3` roots known for this process.
    #[must_use]
    pub fn active_cr3s(&self) -> Vec<u64> {
        self.cr3s.iter().copied().filter(|&c| c != 0).collect()
    }

    /// Best initial virtual address to open in the hex view.
    #[must_use]
    pub const fn default_va(&self) -> u64 {
        if self.image_base != 0 {
            self.image_base
        } else if self.eprocess != 0 {
            self.eprocess
        } else {
            0x0000_7FF6_0000_0000
        }
    }
}

/// One parsed PE section header from a process's `image_base`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeSection {
    /// Section name (e.g. `".text"`, `".rdata"`).
    pub name: String,
    /// Absolute virtual address (`image_base + virtual_address`).
    pub va: u64,
    /// Virtual size in bytes.
    pub virtual_size: u32,
    /// PE section characteristics bitmask.
    pub characteristics: u32,
}

impl PeSection {
    /// Short `RWX` permission string derived from PE characteristics.
    #[must_use]
    pub fn perms(&self) -> String {
        let r = if (self.characteristics & 0x4000_0000) != 0 {
            'R'
        } else {
            '-'
        };
        let w = if (self.characteristics & 0x8000_0000) != 0 {
            'W'
        } else {
            '-'
        };
        let x = if (self.characteristics & 0x2000_0000) != 0 {
            'X'
        } else {
            '-'
        };
        format!("{r}{w}{x}")
    }
}

/// Result of reading a virtual memory window via `hypercall::read_gva`.
#[derive(Clone, Debug)]
pub struct MemoryRead {
    /// Bytes read (length equals requested window; bytes past `valid_len` are
    /// zero).
    pub data: Vec<u8>,
    /// Number of leading bytes successfully read from the guest.
    pub valid_len: usize,
    /// Error message if the first byte could not be read.
    pub error: Option<String>,
}

/// Result of translating a linear address via `hypercall::translate_gva`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GvaTranslation {
    /// Translated guest physical address.
    pub gpa: u64,
    /// Contiguous mapped extent from this address in bytes.
    pub span: u64,
}

/// Snapshot of all processes plus hypervisor status.
pub struct ProcessSnapshot {
    /// Merged process list sorted by PID.
    pub processes: Vec<ProcessEntry>,
    /// Hypervisor `ntos` status.
    pub status: HypervisorStatus,
}

/// Queries both `hypercall::ntos_dump` (when `use_hypervisor` is `true`) and
/// Win32 process APIs, merging them by PID.
#[must_use]
pub fn snapshot_processes(use_hypervisor: bool) -> ProcessSnapshot {
    let win_map = win32::enumerate_processes();
    let (hv_processes, status) = if use_hypervisor {
        query_ntos_dump()
    } else {
        (
            Vec::new(),
            HypervisorStatus {
                enabled: false,
                summary: "Hypervisor disabled (--no-hypervisor)".to_owned(),
                tracking: false,
            },
        )
    };

    let processes = merge_processes(&hv_processes, &win_map);
    ProcessSnapshot { processes, status }
}

/// Queries `hypercall::ntos_dump` safely.
fn query_ntos_dump() -> (Vec<NtosProcess>, HypervisorStatus) {
    let mut dump = NtosDump::zeroed();
    match hypercall::ntos_dump(&mut dump) {
        Answer::Status(Status::Ok) => {
            if let Err(err) = dump.validate() {
                return (
                    Vec::new(),
                    HypervisorStatus {
                        enabled: true,
                        summary: format!("Hypervisor ABI mismatch: {err}"),
                        tracking: false,
                    },
                );
            }
            let level = NtosLevel::from_word(dump.state.level);
            let tracking = level.is_some();
            let listed = dump.listed().to_vec();
            let summary = match level {
                Some(lvl) => format!(
                    "HV tracking {} | {} tracked ({} listed)",
                    lvl.name(),
                    dump.state.tracked,
                    listed.len()
                ),
                None => format!(
                    "HV connected (ntos not tracking — run `ntos track`) | {} cached",
                    listed.len()
                ),
            };
            (
                listed,
                HypervisorStatus {
                    enabled: true,
                    summary,
                    tracking,
                },
            )
        }
        Answer::Status(status) => (
            Vec::new(),
            HypervisorStatus {
                enabled: true,
                summary: format!("HV ntos_dump refused: {status:?}"),
                tracking: false,
            },
        ),
        Answer::Unknown(raw) => (
            Vec::new(),
            HypervisorStatus {
                enabled: true,
                summary: format!("Unknown hypercall reply ({raw:#x})"),
                tracking: false,
            },
        ),
    }
}

/// Merges hypervisor `ntos` process records with Win32 process info by PID.
#[must_use]
pub fn merge_processes(
    hv_list: &[NtosProcess],
    win_map: &BTreeMap<u64, WinProcessInfo>,
) -> Vec<ProcessEntry> {
    let mut merged: BTreeMap<u64, ProcessEntry> = BTreeMap::new();

    for hv in hv_list {
        let win = win_map.get(&hv.id);
        let name = win
            .map(|w| w.name.clone())
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| format!("PID {}", hv.id));
        merged.insert(
            hv.id,
            ProcessEntry {
                pid: hv.id,
                name,
                path: win.and_then(|w| w.path.clone()),
                image_base: hv.base_address,
                eprocess: hv.object,
                cr3s: hv.address_spaces,
                switches: hv.switches,
                working_set: win.and_then(|w| w.working_set),
                peak_working_set: win.and_then(|w| w.peak_working_set),
                private_bytes: win.and_then(|w| w.private_bytes),
                pagefile_usage: win.and_then(|w| w.pagefile_usage),
                page_faults: win.and_then(|w| w.page_faults),
                threads: win.map(|w| w.threads),
                parent_pid: win.map(|w| w.parent_pid),
                in_hypervisor: true,
                protected: win.is_none_or(|w| w.access_denied),
            },
        );
    }

    for (&pid, win) in win_map {
        merged.entry(pid).or_insert_with(|| ProcessEntry {
            pid,
            name: if win.name.is_empty() {
                format!("PID {pid}")
            } else {
                win.name.clone()
            },
            path: win.path.clone(),
            image_base: 0,
            eprocess: 0,
            cr3s: [0; ADDRESS_SPACES],
            switches: 0,
            working_set: win.working_set,
            peak_working_set: win.peak_working_set,
            private_bytes: win.private_bytes,
            pagefile_usage: win.pagefile_usage,
            page_faults: win.page_faults,
            threads: Some(win.threads),
            parent_pid: Some(win.parent_pid),
            in_hypervisor: false,
            protected: win.access_denied,
        });
    }

    merged.into_values().collect()
}

/// Reads `len` bytes starting at `va` in the address space `cr3` via hypercall.
#[must_use]
pub fn read_process_memory(use_hypervisor: bool, cr3: u64, va: u64, len: usize) -> MemoryRead {
    let mut data = vec![0_u8; len];
    if !use_hypervisor {
        return MemoryRead {
            data,
            valid_len: 0,
            error: Some("Hypervisor disabled (--no-hypervisor)".to_owned()),
        };
    }
    if cr3 == 0 {
        return MemoryRead {
            data,
            valid_len: 0,
            error: Some("No CR3 tracked for this process yet (run `ntos track`)".to_owned()),
        };
    }
    let moved = hypercall::read_gva(MemorySpace::Own, cr3, va, &mut data);
    match moved.answer {
        Answer::Status(Status::Ok) => {
            let valid_len = usize::try_from(moved.bytes).unwrap_or(0).min(len);
            MemoryRead {
                data,
                valid_len,
                error: None,
            }
        }
        Answer::Status(status) => MemoryRead {
            data,
            valid_len: 0,
            error: Some(format!("read_gva({va:#018x}) failed: {status:?}")),
        },
        Answer::Unknown(raw) => MemoryRead {
            data,
            valid_len: 0,
            error: Some(format!("read_gva({va:#018x}) unknown status {raw:#x}")),
        },
    }
}

/// Translates `va` in address space `cr3` to a guest physical address.
#[must_use]
pub fn translate_process_va(use_hypervisor: bool, cr3: u64, va: u64) -> Option<GvaTranslation> {
    if !use_hypervisor || cr3 == 0 {
        return None;
    }
    let reply = hypercall::translate_gva(MemorySpace::Own, cr3, va);
    match reply.answer {
        Answer::Status(Status::Ok) => Some(GvaTranslation {
            gpa: reply.address,
            span: reply.contiguous,
        }),
        _ => None,
    }
}

/// Loads Win32 modules for `pid` when accessible.
#[must_use]
pub fn load_modules(pid: u64) -> Vec<ModuleInfo> {
    let Ok(pid32) = u32::try_from(pid) else {
        return Vec::new();
    };
    win32::enumerate_modules(pid32)
}

/// Reads the PE header at `image_base` via hypercall and parses its sections.
#[must_use]
pub fn load_pe_sections(use_hypervisor: bool, cr3: u64, image_base: u64) -> Vec<PeSection> {
    if !use_hypervisor || cr3 == 0 || image_base == 0 {
        return Vec::new();
    }
    let read = read_process_memory(use_hypervisor, cr3, image_base, 4096);
    if read.valid_len < 0x100 {
        return Vec::new();
    }
    parse_pe_sections(&read.data[..read.valid_len], image_base)
}

/// Parses PE32/PE32+ section headers from a raw header page.
#[must_use]
pub fn parse_pe_sections(header: &[u8], image_base: u64) -> Vec<PeSection> {
    if header.len() < 0x40 || &header[0..2] != b"MZ" {
        return Vec::new();
    }
    let e_lfanew = usize::try_from(u32::from_le_bytes([
        header[0x3C],
        header[0x3D],
        header[0x3E],
        header[0x3F],
    ]))
    .unwrap_or(usize::MAX);
    if e_lfanew.saturating_add(24) > header.len() || &header[e_lfanew..e_lfanew + 4] != b"PE\0\0" {
        return Vec::new();
    }
    let coff = e_lfanew + 4;
    let num_sections = usize::from(u16::from_le_bytes([header[coff + 2], header[coff + 3]]));
    let opt_size = usize::from(u16::from_le_bytes([header[coff + 16], header[coff + 17]]));
    let sec_table = coff.saturating_add(20).saturating_add(opt_size);

    let mut sections = Vec::with_capacity(num_sections.min(64));
    for i in 0..num_sections.min(64) {
        let off = sec_table.saturating_add(i * 40);
        if off.saturating_add(40) > header.len() {
            break;
        }
        let raw_name = &header[off..off + 8];
        let name_end = raw_name.iter().position(|&b| b == 0).unwrap_or(8);
        let name = String::from_utf8_lossy(&raw_name[..name_end]).into_owned();
        let virtual_size = u32::from_le_bytes([
            header[off + 8],
            header[off + 9],
            header[off + 10],
            header[off + 11],
        ]);
        let virtual_address = u32::from_le_bytes([
            header[off + 12],
            header[off + 13],
            header[off + 14],
            header[off + 15],
        ]);
        let characteristics = u32::from_le_bytes([
            header[off + 36],
            header[off + 37],
            header[off + 38],
            header[off + 39],
        ]);
        sections.push(PeSection {
            name,
            va: image_base.wrapping_add(u64::from(virtual_address)),
            virtual_size,
            characteristics,
        });
    }
    sections
}

/// Parses a hex virtual address string (with or without `0x` and underscores).
#[must_use]
pub fn parse_hex_u64(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    let cleaned: String = stripped.chars().filter(|&c| c != '_' && c != ' ').collect();
    if cleaned.is_empty() {
        return None;
    }
    u64::from_str_radix(&cleaned, 16).ok()
}

/// Parses a space-separated hex byte pattern (e.g. `"4D 5A 90 00"` or
/// `"4d5a"`).
#[must_use]
pub fn parse_hex_pattern(raw: &str) -> Option<Vec<u8>> {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '_')
        .collect();
    if cleaned.is_empty() || !cleaned.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(cleaned.len() / 2);
    for chunk in cleaned.as_bytes().as_chunks::<2>().0 {
        let s = core::str::from_utf8(chunk).ok()?;
        out.push(u8::from_str_radix(s, 16).ok()?);
    }
    Some(out)
}

/// Formats a byte count into a compact human-readable string (`KiB` / `MiB` /
/// `GiB`).
#[must_use]
pub fn format_bytes(bytes: u64) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * KIB;
    const GIB: u64 = 1024 * MIB;

    if bytes >= GIB {
        format!("{}.{:02} GiB", bytes / GIB, (bytes % GIB) * 100 / GIB)
    } else if bytes >= MIB {
        format!("{}.{:01} MiB", bytes / MIB, (bytes % MIB) * 10 / MIB)
    } else if bytes >= KIB {
        format!("{} KiB", bytes / KIB)
    } else {
        format!("{bytes} B")
    }
}

/// Checks whether `addr` is a non-zero canonical 48-bit x86-64 address.
#[must_use]
pub const fn is_canonical_nonzero(addr: u64) -> bool {
    if addr == 0 {
        return false;
    }
    let top = addr >> 47;
    top == 0 || top == 0x1_FFFF
}

#[cfg(test)]
mod tests {
    use super::{
        format_bytes, is_canonical_nonzero, parse_hex_pattern, parse_hex_u64, parse_pe_sections,
    };

    #[test]
    fn parses_hex_addresses_and_patterns() {
        assert_eq!(parse_hex_u64("0x7ff6_1234_0000"), Some(0x7ff6_1234_0000));
        assert_eq!(
            parse_hex_u64("fffff80012345678"),
            Some(0xffff_f800_1234_5678)
        );
        assert_eq!(parse_hex_u64(""), None);

        assert_eq!(
            parse_hex_pattern("4D 5A 90 00"),
            Some(vec![0x4D, 0x5A, 0x90, 0x00])
        );
        assert_eq!(parse_hex_pattern("4d5a"), Some(vec![0x4D, 0x5A]));
        assert_eq!(parse_hex_pattern("4D5"), None);
    }

    #[test]
    fn parses_pe_section_table() {
        let mut buf = vec![0_u8; 512];
        buf[0..2].copy_from_slice(b"MZ");
        buf[0x3C..0x40].copy_from_slice(&0x80_u32.to_le_bytes());
        buf[0x80..0x84].copy_from_slice(b"PE\0\0");
        // NumberOfSections = 1, SizeOfOptionalHeader = 0x10
        buf[0x86..0x88].copy_from_slice(&1_u16.to_le_bytes());
        buf[0x94..0x96].copy_from_slice(&0x10_u16.to_le_bytes());
        // Section starts at 0x80 + 4 + 20 + 0x10 = 0xA8
        let sec = 0xA8;
        buf[sec..sec + 5].copy_from_slice(b".text");
        buf[sec + 8..sec + 12].copy_from_slice(&0x3000_u32.to_le_bytes());
        buf[sec + 12..sec + 16].copy_from_slice(&0x1000_u32.to_le_bytes());
        buf[sec + 36..sec + 40].copy_from_slice(&0x6000_0020_u32.to_le_bytes());

        let sections = parse_pe_sections(&buf, 0x1_4000_0000);
        assert_eq!(sections.len(), 1);
        assert_eq!(sections[0].name, ".text");
        assert_eq!(sections[0].va, 0x1_4000_1000);
        assert_eq!(sections[0].virtual_size, 0x3000);
        assert_eq!(sections[0].perms(), "R-X");
    }

    #[test]
    fn formats_bytes_and_checks_canonical() {
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(8192), "8 KiB");
        assert_eq!(format_bytes(10 * 1024 * 1024), "10.0 MiB");
        assert!(is_canonical_nonzero(0x0000_7FF6_1234_0000));
        assert!(is_canonical_nonzero(0xFFFF_F800_1234_0000));
        assert!(!is_canonical_nonzero(0));
        assert!(!is_canonical_nonzero(0x0001_0000_0000_0000));
    }
}
