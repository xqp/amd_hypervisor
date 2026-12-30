#![no_std]
//! AMD-Vi (`IOMMU`) IOVA-to-GPA translation for device DMA.
//!
//! Shared by the drivers that must read or patch a buffer a PCI device wrote by
//! DMA: when an operating system enables the AMD IOMMU in translated mode, the
//! address the device was handed — an `NVMe` queue pointer, a GPU firmware
//! buffer pointer — is a device-visible IOVA, not a guest physical address.
//! Reaching that buffer from the hypervisor requires resolving the IOVA through
//! the IOMMU's live device table and v1 I/O page tables.
//!
//! When no AMD IOMMU is present, when `IommuEn` is clear, or when the device's
//! table entry selects passthrough (`Mode = 0`), every address passes through
//! unchanged as a guest physical address.

extern crate alloc;

use alloc::boxed::Box;

use log::{info, warn};
use memory::Physical;
use paging::{AddressSpace, CacheType, Mapping, Protection};
use pci::{Address, Function, Offset, Topology};
use x86_64::PhysAddr;

/// One 4 KiB page: the IOMMU device table's and I/O page tables' granularity.
const PAGE: u64 = 4096;

/// AMD's PCI vendor identifier.
const AMD: u16 = 0x1022;

/// PCI base class / subclass for an IOMMU (`08:06`).
const BASE_CLASS_SYSTEM: u8 = 0x08;
const SUB_CLASS_IOMMU: u8 = 0x06;

/// PCI status register offset and its Capabilities List bit.
const PCI_STATUS: u16 = 0x06;
const PCI_STATUS_CAP_LIST: u16 = 1 << 4;

/// PCI Capabilities Pointer offset (standard type 0 header).
const PCI_CAP_PTR: u16 = 0x34;

/// PCI Capability ID for AMD Secure Device (`0x0f`) and the IOMMU capability
/// type (`0b011` in header bits `18:16`).
const CAP_ID_SECURE_DEVICE: u8 = 0x0f;
const CAP_TYPE_IOMMU: u32 = 0b011;

/// Mask for bits `31:14` of the IOMMU Base Address Low register (`cap + 0x04`).
const MMIO_BASE_LOW_MASK: u32 = 0xffff_c000;

/// AMD-Vi MMIO register offsets within the first 4 KiB page.
const REG_DEV_TAB_BASE: u64 = 0x0000;
const REG_CONTROL: u64 = 0x0018;

/// `IommuEn` bit in the AMD-Vi Control Register (`0x0018`).
const CONTROL_IOMMU_EN: u64 = 1;

/// Physical address bits `51:12` in AMD-Vi table bases, DTEs, and PTEs.
const ADDR_MASK: u64 = 0x000f_ffff_ffff_f000;

/// Device Table Base Register `Size` field mask (bits `8:0`, 4 KiB pages - 1).
const DEV_TAB_SIZE_MASK: u64 = 0x1ff;

/// Device Table Entries per 4 KiB page (each DTE is 32 bytes).
const DTES_PER_PAGE: u64 = PAGE / DTE_BYTES;

/// Size of one AMD-Vi Device Table Entry in bytes.
const DTE_BYTES: u64 = 32;

/// DTE quadword 0 flags: `V` (Valid, bit 0) and `TV` (Translation Valid, bit
/// 1).
const DTE_VALID: u64 = 1 << 0;
const DTE_TV: u64 = 1 << 1;

/// DTE quadword 2 bit 0 (`GV`: Guest/v2 page-table translation valid).
const DTE_GV: u64 = 1 << 0;

/// AMD-Vi v1 page table entry `PR` (Present) bit.
const PTE_PRESENT: u64 = 1 << 0;

/// `Next Level` value encoding a variable-size large page leaf (`AMD-Vi`
/// §2.2.6).
const NEXT_LEVEL_LARGE: u8 = 7;

/// Maximum PCI capability hops inside the 256-byte legacy configuration space.
const MAX_CAP_STEPS: usize = 48;

/// One mapped AMD-Vi IOMMU register page.
pub struct Iommu {
    /// Read-only uncached mapping of the first 4 KiB of the IOMMU MMIO block.
    mmio: Mapping,
}

/// Per-controller IOVA translator (zero-allocation, copyable handle).
#[derive(Clone, Copy)]
pub struct Translator {
    iommu: Option<&'static Iommu>,
    device_id: u16,
}

impl Translator {
    /// A translator for `function`, backed by `iommu` if one exists on its
    /// segment.
    #[must_use]
    pub const fn new(iommu: Option<&'static Iommu>, address: Address) -> Self {
        Self {
            iommu,
            device_id: device_id(address),
        }
    }

    /// Resolves a device-visible `iova` into a guest physical address.
    #[must_use]
    pub fn translate(self, physical: &Physical, iova: u64) -> Option<PhysAddr> {
        match self.iommu {
            Some(iommu) => iommu.translate(physical, self.device_id, iova),
            None => PhysAddr::try_new(iova).ok(),
        }
    }
}

impl Iommu {
    /// Finds and maps the first AMD-Vi IOMMU on `segment`, if one is present
    /// and has a firmware-programmed MMIO base.
    pub fn discover(
        space: &mut AddressSpace,
        topology: &Topology,
        segment: pci::Segment,
    ) -> Option<&'static Self> {
        for function in topology.functions() {
            if function.address().segment() != segment
                || function.vendor() != AMD
                || function.class().base() != BASE_CLASS_SYSTEM
                || function.class().sub() != SUB_CLASS_IOMMU
            {
                continue;
            }
            let Some(base) = mmio_base(function) else {
                warn!(
                    "iommu: AMD IOMMU {} has no programmed MMIO base",
                    function.address()
                );
                continue;
            };
            // SAFETY: `base` is the firmware-assigned AMD-Vi MMIO register
            // block (16 KiB aligned, never RAM). Mapped read-only and
            // uncached-minus so live `Control` and `DevTabBase` reads observe
            // guest updates without side effects.
            let mmio = match unsafe {
                space.map_physical(base, PAGE, Protection::ReadOnly, CacheType::UncachedMinus)
            } {
                Ok(mapping) => mapping,
                Err(error) => {
                    warn!(
                        "iommu: AMD IOMMU {} at {:#x} could not be mapped: {error}",
                        function.address(),
                        base.as_u64()
                    );
                    continue;
                }
            };
            info!(
                "iommu: AMD IOMMU {} mapped at {:#x} for IOVA translation",
                function.address(),
                base.as_u64()
            );
            return Some(Box::leak(Box::new(Self { mmio })));
        }
        None
    }

    /// Reads one 64-bit register from the mapped first page of the IOMMU.
    fn reg(&self, offset: u64) -> u64 {
        let ptr = (self.mmio.addr() + offset).as_u64() as *const u64;
        // SAFETY: `self.mmio` covers `PAGE` (4096) bytes of uncached MMIO
        // registers; callers only pass 8-byte-aligned register offsets
        // (`0x0000` and `0x0018`) well within that page.
        unsafe { ptr.read_volatile() }
    }

    /// Resolves `iova` for `device_id` using the live AMD-Vi device table and
    /// v1 I/O page tables, or returns `iova` unchanged when translation is off.
    fn translate(&self, physical: &Physical, device_id: u16, iova: u64) -> Option<PhysAddr> {
        let control = self.reg(REG_CONTROL);
        if control == u64::MAX || control & CONTROL_IOMMU_EN == 0 {
            return PhysAddr::try_new(iova).ok();
        }
        let dev_tab = self.reg(REG_DEV_TAB_BASE);
        let dev_tab_base = dev_tab & ADDR_MASK;
        let max_entries = ((dev_tab & DEV_TAB_SIZE_MASK) + 1) * DTES_PER_PAGE;
        if dev_tab_base == 0 || u64::from(device_id) >= max_entries {
            return PhysAddr::try_new(iova).ok();
        }
        let dte_addr =
            PhysAddr::try_new(dev_tab_base.checked_add(u64::from(device_id) * DTE_BYTES)?).ok()?;
        let mut dte_bytes = [0_u8; 24];
        physical.read(dte_addr, &mut dte_bytes).ok()?;
        let qw0 = u64::from_le_bytes(dte_bytes[0..8].try_into().ok()?);
        let qw2 = u64::from_le_bytes(dte_bytes[16..24].try_into().ok()?);
        translate_dte(qw0, qw2, iova, |address| {
            let mut raw = [0_u8; 8];
            physical.read(address, &mut raw).ok()?;
            Some(u64::from_le_bytes(raw))
        })
    }
}

/// Computes the 16-bit PCI Requester / Device ID (`bus:dev.fn`) indexing the
/// AMD-Vi device table.
#[must_use]
const fn device_id(address: Address) -> u16 {
    ((address.bus().get() as u16) << 8)
        | ((address.device() as u16) << 3)
        | (address.function() as u16)
}

/// Locates the AMD-Vi IOMMU Capability Block (`0x0f`, type `0b011`) in
/// `function`'s PCI configuration space and returns its MMIO base address.
fn mmio_base(function: &Function) -> Option<PhysAddr> {
    let status = pci::read_u16(function, Offset::new(PCI_STATUS)).ok()?;
    if status & PCI_STATUS_CAP_LIST == 0 {
        return None;
    }
    let mut ptr = pci::read_u8(function, Offset::new(PCI_CAP_PTR)).ok()? & !0x03;
    let mut visited = 0_u64;
    for _ in 0..MAX_CAP_STEPS {
        if ptr < 0x40 {
            return None;
        }
        let slot = u32::from(ptr >> 2);
        if visited & (1_u64 << slot) != 0 {
            return None;
        }
        visited |= 1_u64 << slot;
        let header = pci::read_u32(function, Offset::new(u16::from(ptr))).ok()?;
        let id = (header & 0xff) as u8;
        let next = ((header >> 8) & 0xff) as u8 & !0x03;
        let cap_type = (header >> 16) & 0x7;
        if id == CAP_ID_SECURE_DEVICE && cap_type == CAP_TYPE_IOMMU {
            let low = pci::read_u32(function, Offset::new(u16::from(ptr) + 4)).ok()?;
            let high = pci::read_u32(function, Offset::new(u16::from(ptr) + 8)).ok()?;
            let raw = (u64::from(high) << 32) | u64::from(low & MMIO_BASE_LOW_MASK);
            if raw == 0 {
                return None;
            }
            return PhysAddr::try_new(raw).ok();
        }
        ptr = next;
    }
    None
}

/// Decodes DTE quadwords 0 and 2 and translates `iova` via `read_u64`.
fn translate_dte(
    qw0: u64,
    qw2: u64,
    iova: u64,
    read_u64: impl Fn(PhysAddr) -> Option<u64>,
) -> Option<PhysAddr> {
    if qw0 & DTE_VALID == 0 || qw0 & DTE_TV == 0 {
        return PhysAddr::try_new(iova).ok();
    }
    let mode = ((qw0 >> 9) & 0x7) as u8;
    if mode == 0 {
        if qw2 & DTE_GV != 0 {
            // v2 page-table translation is not walked here; fail open.
            return None;
        }
        return PhysAddr::try_new(iova).ok();
    }
    if mode == NEXT_LEVEL_LARGE {
        return None;
    }
    let root = qw0 & ADDR_MASK;
    if root == 0 {
        return None;
    }
    walk_v1(root, mode, iova, read_u64)
}

/// Walks an AMD-Vi v1 `mode`-level I/O page table rooted at `root`.
fn walk_v1(
    root: u64,
    mode: u8,
    iova: u64,
    read_u64: impl Fn(PhysAddr) -> Option<u64>,
) -> Option<PhysAddr> {
    let va_bits = 12 + u32::from(mode) * 9;
    if va_bits < 64 && (iova >> va_bits) != 0 {
        return None;
    }
    let mut table = root;
    let mut level = mode;
    while level >= 1 {
        let shift = 12 + u32::from(level - 1) * 9;
        let index = (iova >> shift) & 0x1ff;
        let entry_addr = PhysAddr::try_new(table.checked_add(index * 8)?).ok()?;
        let pte = read_u64(entry_addr)?;
        if pte & PTE_PRESENT == 0 {
            return None;
        }
        let next_level = ((pte >> 9) & 0x7) as u8;
        match next_level {
            0 => {
                // AMD-Vi §2.2.6: `NextLevel = 0` terminates translation at the
                // current level's page size (`4 KiB` at level 1, `2 MiB` at
                // level 2, `1 GiB` at level 3, ...).
                let page_mask = (1_u64 << shift) - 1;
                let gpa = ((pte & ADDR_MASK) & !page_mask) | (iova & page_mask);
                return PhysAddr::try_new(gpa).ok();
            }
            NEXT_LEVEL_LARGE => {
                let ones = ((pte & ADDR_MASK) >> 12).trailing_ones();
                let page_shift = 13 + ones;
                if page_shift >= 52 {
                    return None;
                }
                let page_mask = (1_u64 << page_shift) - 1;
                let gpa = ((pte & ADDR_MASK) & !page_mask) | (iova & page_mask);
                return PhysAddr::try_new(gpa).ok();
            }
            next if next < level => {
                table = pte & ADDR_MASK;
                if table == 0 {
                    return None;
                }
                level = next;
            }
            _ => return None,
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use x86_64::PhysAddr;

    use super::{DTE_GV, DTE_TV, DTE_VALID, PTE_PRESENT, translate_dte};

    fn dte(mode: u8, root: u64) -> u64 {
        DTE_VALID | DTE_TV | (u64::from(mode) << 9) | root
    }

    fn pde(next_level: u8, next_table: u64) -> u64 {
        PTE_PRESENT | (u64::from(next_level) << 9) | next_table
    }

    fn pte_4k(phys: u64) -> u64 {
        PTE_PRESENT | phys
    }

    fn pte_2m(phys_2m_aligned: u64) -> u64 {
        // AMD-Vi §2.2.6: NextLevel = 7, bits 19:12 = 1 (8 ones), bit 20 = 0.
        PTE_PRESENT | (7 << 9) | phys_2m_aligned | 0x000f_f000
    }

    #[test]
    fn walks_level2_and_level3_next_level_zero_large_pages() {
        let l3 = 0x1000_u64;
        let l2 = 0x2000_u64;
        let two_mib_iova = 0x0001_5828_3456_u64;
        let root = dte(3, l3);
        let l3_idx = (two_mib_iova >> 30) & 0x1ff;
        let l2_idx = (two_mib_iova >> 21) & 0x1ff;

        let two_mib_gpa = translate_dte(root, 0, two_mib_iova, |addr| match addr.as_u64() {
            a if a == l3 + l3_idx * 8 => Some(pde(2, l2)),
            // Level-2 leaf with NextLevel = 0 (2 MiB page at 0x1_5820_0000).
            a if a == l2 + l2_idx * 8 => Some(PTE_PRESENT | 0x0001_5820_0000),
            _ => None,
        });
        assert_eq!(two_mib_gpa, Some(PhysAddr::new(0x0001_5828_3456)));

        let one_gib_iova = 0x0002_1234_5678_u64;
        let gib_l3_idx = (one_gib_iova >> 30) & 0x1ff;
        let one_gib_gpa = translate_dte(root, 0, one_gib_iova, |addr| match addr.as_u64() {
            // Level-3 leaf with NextLevel = 0 (1 GiB page at 0x2_0000_0000).
            a if a == l3 + gib_l3_idx * 8 => Some(PTE_PRESENT | 0x0002_0000_0000),
            _ => None,
        });
        assert_eq!(one_gib_gpa, Some(PhysAddr::new(0x0002_1234_5678)));
    }

    #[test]
    fn passthrough_or_invalid_dte_returns_identity() {
        assert_eq!(
            translate_dte(0, 0, 0x1234_5678, |_| None),
            Some(PhysAddr::new(0x1234_5678))
        );
        assert_eq!(
            translate_dte(DTE_VALID | DTE_TV, 0, 0x1234_5678, |_| None),
            Some(PhysAddr::new(0x1234_5678))
        );
        // v2 guest translation fails open instead of misinterpreting as GPA.
        assert_eq!(
            translate_dte(DTE_VALID | DTE_TV, DTE_GV, 0x1234_5678, |_| None),
            None
        );
    }

    #[test]
    fn walks_three_level_v1_4k_mapping() {
        let iova = 0x0000_0000_ffff_f234_u64;
        // Level 3 idx = (0xffff_f234 >> 30) & 0x1ff = 3
        // Level 2 idx = (0xffff_f234 >> 21) & 0x1ff = 0x1ff
        // Level 1 idx = (0xffff_f234 >> 12) & 0x1ff = 0x1ff
        let l3 = 0x0010_0000_u64;
        let l2 = 0x0020_0000_u64;
        let l1 = 0x0030_0000_u64;
        let target_page = 0x0045_6000_u64;
        let result = translate_dte(dte(3, l3), 0, iova, |addr| match addr.as_u64() {
            x if x == l3 + 3 * 8 => Some(pde(2, l2)),
            x if x == l2 + 0x1ff * 8 => Some(pde(1, l1)),
            x if x == l1 + 0x1ff * 8 => Some(pte_4k(target_page)),
            _ => None,
        });
        assert_eq!(result, Some(PhysAddr::new(target_page | 0x234)));
    }

    #[test]
    fn walks_2m_large_page_with_next_level_7() {
        let iova = 0x0000_0000_4023_4567_u64;
        // Level 3 idx = (0x4023_4567 >> 30) & 0x1ff = 1
        // Level 2 idx = (0x4023_4567 >> 21) & 0x1ff = 1
        let l3 = 0x0010_0000_u64;
        let l2 = 0x0020_0000_u64;
        let phys_2m = 0x0080_0000_u64;
        let result = translate_dte(dte(3, l3), 0, iova, |addr| match addr.as_u64() {
            x if x == l3 + 8 => Some(pde(2, l2)),
            x if x == l2 + 8 => Some(pte_2m(phys_2m)),
            _ => None,
        });
        assert_eq!(result, Some(PhysAddr::new(phys_2m | (iova & 0x1f_ffff))));
    }

    #[test]
    fn rejects_iova_above_paging_mode_and_non_decreasing_levels() {
        let l3 = 0x0010_0000_u64;
        // Mode 3 covers 39 bits; bit 39 set must be rejected.
        assert_eq!(translate_dte(dte(3, l3), 0, 1 << 39, |_| Some(0)), None);
        // Self-looping next_level == level must be rejected.
        assert_eq!(
            translate_dte(dte(3, l3), 0, 0x1000, |_| Some(pde(3, l3))),
            None
        );
    }
}
