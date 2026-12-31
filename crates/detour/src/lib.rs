//! NPT execute-trap (`NX=1`) kernel-function detours.
//!
//! Up to [`DETOUR_SLOTS`] kernel-function entry addresses may be hooked at once
//! without modifying a single byte of guest code. Each hooked function's 4 KiB
//! guest physical page is marked non-executable (`NX=1`) in the nested page
//! tables while remaining natively readable and writable:
//!
//! - Reads (including `PatchGuard` / HVCI integrity checks) execute at native
//!   speed with zero VM-exits and always observe the original guest bytes.
//! - Instruction fetches on a hooked page raise `#VMEXIT(NPF)` with
//!   `instruction_fetch == true`:
//!   - If `RIP` matches a hooked entry point with [`DetourKind::Override`] or
//!     [`DetourKind::Redirect`], the hypervisor updates guest registers
//!     directly and resumes without single-stepping.
//!   - If `RIP` is another instruction on the same 4 KiB page (or
//!     [`DetourKind::CountOnly`]), the hypervisor increments the page's active
//!     single-step refcount, clears `NX` on the `0 -> 1` transition, sets
//!     `RFLAGS.TF = 1`, and restores `NX=1` on the matching `#DB` exit once the
//!     refcount drops back to zero.
//!
//! # Fast path when idle
//!
//! Until a detour is installed, [`any_active`] is a single relaxed atomic load
//! returning `false`.

#![no_std]

#[cfg(test)]
extern crate std;

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use hypercall::{
    DETOUR_SLOTS, DetourDump, DetourInstall, DetourKind, DetourPresent, DetourRemove, DetourSlot,
    DumpHeader,
};
use spin::RwLock;
use x86_64::PhysAddr;

/// Page size in bytes (4 KiB).
const PAGE_SIZE: u64 = 4096;

/// `RFLAGS.TF` (bit 8): hardware single-step trap flag.
pub const RFLAGS_TF: u64 = 1 << 8;

/// `DR6.BS` (bit 14): single-step debug condition bit.
pub const DR6_BS: u64 = 1 << 14;

/// Fixed-1 reserved bits of architectural `DR6` at reset.
pub const DR6_RESET: u64 = 0xFFFF_0FF0;

/// Architectural `DR6` condition bits (`B0`–`B3`, `BD`, `BS`, `BT`).
const DR6_CONDITIONS: u64 = 0xE00F;

/// Guest linear-memory reader used by [`DetourKind::Override`] to pop the
/// return address from `[RSP]`.
pub trait GuestMemory {
    /// Reads `out.len()` bytes starting at guest virtual address `va`.
    fn read(&self, va: u64, out: &mut [u8]) -> bool;
}

/// One registered detour entry in the global table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Entry {
    address: u64,
    page: PhysAddr,
    kind: DetourKind,
    param: u64,
}

/// Per-page tracking for NX protection and concurrent single-step refcounting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PageState {
    page: PhysAddr,
    hooks: u32,
    stepping: u32,
}

/// Lock-free telemetry counters indexed by slot.
struct SlotCounters {
    hits: AtomicU64,
    pass_throughs: AtomicU64,
    errors: AtomicU64,
}

impl SlotCounters {
    const fn new() -> Self {
        Self {
            hits: AtomicU64::new(0),
            pass_throughs: AtomicU64::new(0),
            errors: AtomicU64::new(0),
        }
    }

    fn reset(&self) {
        self.hits.store(0, Ordering::Relaxed);
        self.pass_throughs.store(0, Ordering::Relaxed);
        self.errors.store(0, Ordering::Relaxed);
    }
}

/// Global detour registry protected by a read-write lock.
struct Registry {
    slots: [Option<Entry>; DETOUR_SLOTS],
    pages: [Option<PageState>; DETOUR_SLOTS],
}

impl Registry {
    const fn new() -> Self {
        Self {
            slots: [None; DETOUR_SLOTS],
            pages: [None; DETOUR_SLOTS],
        }
    }

    fn page_count(&self) -> u32 {
        let count = self.pages.iter().filter(|p| p.is_some()).count();
        u32::try_from(count).unwrap_or(0)
    }

    fn active_count(&self) -> u32 {
        let count = self.slots.iter().filter(|s| s.is_some()).count();
        u32::try_from(count).unwrap_or(0)
    }

    /// Increments the hook count for `page`, returning `true` when `page` was
    /// newly added and must be marked `NX=1` in NPT.
    fn add_page_ref(&mut self, page: PhysAddr) -> bool {
        if let Some(state) = self
            .pages
            .iter_mut()
            .flatten()
            .find(|state| state.page == page)
        {
            state.hooks += 1;
            return false;
        }
        if let Some(empty) = self.pages.iter_mut().find(|slot| slot.is_none()) {
            *empty = Some(PageState {
                page,
                hooks: 1,
                stepping: 0,
            });
            return true;
        }
        false
    }

    /// Decrements the hook count for `page`, returning `true` when the last
    /// hook on `page` was removed and NPT `NX=1` must be released.
    fn remove_page_ref(&mut self, page: PhysAddr) -> bool {
        for slot in &mut self.pages {
            if let Some(state) = slot
                && state.page == page
            {
                state.hooks = state.hooks.saturating_sub(1);
                if state.hooks == 0 {
                    *slot = None;
                    return true;
                }
                return false;
            }
        }
        false
    }

    fn begin_step(&mut self, page: PhysAddr) -> Option<bool> {
        let state = self
            .pages
            .iter_mut()
            .flatten()
            .find(|state| state.page == page)?;
        let was_zero = state.stepping == 0;
        state.stepping = state.stepping.saturating_add(1);
        Some(was_zero)
    }

    fn finish_step(&mut self, page: PhysAddr) -> bool {
        let Some(state) = self
            .pages
            .iter_mut()
            .flatten()
            .find(|state| state.page == page)
        else {
            return false;
        };
        state.stepping = state.stepping.saturating_sub(1);
        state.stepping == 0
    }
}

static REGISTRY: RwLock<Registry> = RwLock::new(Registry::new());
static COUNTERS: [SlotCounters; DETOUR_SLOTS] = [const { SlotCounters::new() }; DETOUR_SLOTS];
static ACTIVE: AtomicU32 = AtomicU32::new(0);

/// Whether at least one NPT execute-trap detour is currently installed.
#[must_use]
#[inline]
pub fn any_active() -> bool {
    ACTIVE.load(Ordering::Relaxed) != 0
}

/// Whether `page` (4 KiB-aligned) currently carries at least one active detour.
#[must_use]
pub fn is_trapped_page(page: PhysAddr) -> bool {
    if !any_active() {
        return false;
    }
    let aligned = page.align_down(PAGE_SIZE);
    REGISTRY
        .read()
        .pages
        .iter()
        .flatten()
        .any(|state| state.page == aligned)
}

/// NPT transitions the caller must execute after [`install`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InstallPlan {
    /// Slot index assigned to the detour.
    pub slot: usize,
    /// Page that newly became hooked and must be protected with
    /// `Trap::Execute`.
    pub protect_page: Option<PhysAddr>,
    /// Previous page that lost its last hook (when updating an existing VA
    /// whose physical backing moved) and must be released.
    pub release_page: Option<PhysAddr>,
}

/// NPT transition the caller must execute after [`remove`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RemovePlan {
    /// Slot index that was cleared.
    pub slot: usize,
    /// Page that lost its last hook and must be released from `Trap::Execute`.
    pub release_page: Option<PhysAddr>,
}

/// Pages the caller must release from `Trap::Execute` after [`clear`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClearPlan {
    pages: [Option<PhysAddr>; DETOUR_SLOTS],
    count: usize,
}

impl ClearPlan {
    /// Iterates over every 4 KiB page that must be released in NPT.
    pub fn pages(&self) -> impl Iterator<Item = PhysAddr> + '_ {
        self.pages[..self.count].iter().flatten().copied()
    }
}

/// Why [`install`] refused a detour specification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InstallError {
    /// Address, kind, param, flags, or page alignment failed validation.
    Invalid,
    /// All [`DETOUR_SLOTS`] slots are already occupied by other addresses.
    Full,
}

/// Why [`remove`] refused a removal request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RemoveError {
    /// Address failed canonical validation.
    Invalid,
    /// No active slot holds the requested address.
    NotFound,
}

/// Registers or updates a detour at `spec.address` backed by 4 KiB-aligned
/// `page` in the global registry.
///
/// The caller must apply [`InstallPlan::protect_page`] and
/// [`InstallPlan::release_page`] to the partition's NPT. If protecting
/// `protect_page` fails, call [`rollback_install`] to undo the registration.
///
/// # Errors
///
/// [`InstallError::Invalid`] if `spec` is invalid or `page` is not 4 KiB
/// aligned; [`InstallError::Full`] when all [`DETOUR_SLOTS`] slots are full.
pub fn install(spec: &DetourInstall, page: PhysAddr) -> Result<InstallPlan, InstallError> {
    if !spec.valid() || !page.is_aligned(PAGE_SIZE) {
        return Err(InstallError::Invalid);
    }
    let kind = DetourKind::from_bits(spec.kind).ok_or(InstallError::Invalid)?;
    let mut reg = REGISTRY.write();

    if let Some(index) = reg
        .slots
        .iter()
        .position(|slot| slot.is_some_and(|e| e.address == spec.address))
    {
        let prev_page = reg.slots[index].map(|e| e.page);
        let (protect_page, release_page) = if prev_page == Some(page) {
            (None, None)
        } else {
            let protect = reg.add_page_ref(page).then_some(page);
            let release = prev_page.and_then(|old| reg.remove_page_ref(old).then_some(old));
            (protect, release)
        };
        reg.slots[index] = Some(Entry {
            address: spec.address,
            page,
            kind,
            param: spec.param,
        });
        COUNTERS[index].reset();
        ACTIVE.store(reg.active_count(), Ordering::Release);
        return Ok(InstallPlan {
            slot: index,
            protect_page,
            release_page,
        });
    }

    let index = reg
        .slots
        .iter()
        .position(Option::is_none)
        .ok_or(InstallError::Full)?;
    let protect_page = reg.add_page_ref(page).then_some(page);
    reg.slots[index] = Some(Entry {
        address: spec.address,
        page,
        kind,
        param: spec.param,
    });
    COUNTERS[index].reset();
    ACTIVE.store(reg.active_count(), Ordering::Release);
    Ok(InstallPlan {
        slot: index,
        protect_page,
        release_page: None,
    })
}

/// Undoes a freshly registered detour after NPT protection failed.
pub fn rollback_install(address: u64) {
    let mut reg = REGISTRY.write();
    if let Some(index) = reg
        .slots
        .iter()
        .position(|slot| slot.is_some_and(|e| e.address == address))
        && let Some(entry) = reg.slots[index].take()
    {
        let _ = reg.remove_page_ref(entry.page);
        COUNTERS[index].reset();
        ACTIVE.store(reg.active_count(), Ordering::Release);
    }
}

/// Removes the installed detour matching `spec.address`.
///
/// # Errors
///
/// [`RemoveError::Invalid`] for a non-canonical or zero address;
/// [`RemoveError::NotFound`] when no slot holds `spec.address`.
pub fn remove(spec: &DetourRemove) -> Result<RemovePlan, RemoveError> {
    if !spec.valid() {
        return Err(RemoveError::Invalid);
    }
    let mut reg = REGISTRY.write();
    let index = reg
        .slots
        .iter()
        .position(|slot| slot.is_some_and(|e| e.address == spec.address))
        .ok_or(RemoveError::NotFound)?;
    let release_page = reg.slots[index]
        .take()
        .and_then(|entry| reg.remove_page_ref(entry.page).then_some(entry.page));
    COUNTERS[index].reset();
    ACTIVE.store(reg.active_count(), Ordering::Release);
    Ok(RemovePlan {
        slot: index,
        release_page,
    })
}

/// Removes all installed detours and returns every 4 KiB page that must be
/// released from `Trap::Execute`.
#[must_use]
pub fn clear() -> ClearPlan {
    let mut reg = REGISTRY.write();
    let mut pages = [None; DETOUR_SLOTS];
    let mut count = 0;
    for slot in &mut reg.pages {
        if let Some(state) = slot.take() {
            pages[count] = Some(state.page);
            count += 1;
        }
    }
    for (index, slot) in reg.slots.iter_mut().enumerate() {
        *slot = None;
        COUNTERS[index].reset();
    }
    ACTIVE.store(0, Ordering::Release);
    ClearPlan { pages, count }
}

/// Snapshots all detour slots and counters into a [`DetourDump`].
#[must_use]
pub fn dump(cpu_index: u32, apic_id: u32, cpl: u32, processors: u32) -> DetourDump {
    let reg = REGISTRY.read();
    let mut out = DetourDump {
        header: DumpHeader::new::<DetourDump>(
            DetourPresent::SLOTS,
            cpu_index,
            apic_id,
            cpl,
            processors,
        ),
        active: reg.active_count(),
        pages: reg.page_count(),
        slots: [DetourSlot::zeroed(); DETOUR_SLOTS],
    };
    for (index, entry) in reg.slots.iter().enumerate() {
        if let Some(entry) = entry {
            out.slots[index] = DetourSlot {
                address: entry.address,
                gpa: entry.page.as_u64(),
                param: entry.param,
                kind: entry.kind as u32,
                reserved: 0,
                hits: COUNTERS[index].hits.load(Ordering::Relaxed),
                pass_throughs: COUNTERS[index].pass_throughs.load(Ordering::Relaxed),
                errors: COUNTERS[index].errors.load(Ordering::Relaxed),
            };
        }
    }
    out
}

/// Guest register snapshot delivered on an instruction-fetch NPF exit.
#[derive(Clone, Copy, Debug)]
pub struct FetchFrame {
    /// Guest `RIP` of the faulting instruction fetch.
    pub rip: u64,
    /// Guest `RSP` at the faulting instruction.
    pub rsp: u64,
    /// Guest `RFLAGS` at the faulting instruction.
    pub rflags: u64,
    /// Guest physical address reported by `exit_info_2`.
    pub gpa: PhysAddr,
    /// Guest `CPL` (`0` = kernel, `3` = user).
    pub cpl: u8,
}

/// What the exit handler must do after [`Cpu::fetch_fault`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FetchOutcome {
    /// `frame.gpa` is not a detour-managed page.
    NotOurs,
    /// Skip the intercepted function: write `RAX`, `RIP`, `RSP` and resume.
    Return {
        /// Return value written into `RAX`.
        rax: u64,
        /// Return address popped from `[RSP]`.
        rip: u64,
        /// New stack pointer (`rsp + 8`).
        rsp: u64,
    },
    /// Redirect execution to a guest handler by writing `RIP = rip` and resume.
    Redirect {
        /// Canonical target virtual address written into `RIP`.
        rip: u64,
    },
    /// Single-step the faulting instruction by temporarily clearing `NX` (when
    /// `allow_execute` is `true`) and setting `RFLAGS.TF = 1`.
    SingleStep {
        /// 4 KiB-aligned page whose `NX` bit is being temporarily cleared.
        page: PhysAddr,
        /// Whether this CPU transitioned the page's step refcount `0 -> 1` and
        /// must call `set_execute(page, true)`.
        allow_execute: bool,
    },
}

/// What the `#DB` exit handler must do after [`Cpu::debug_step`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StepOutcome {
    /// This processor was not single-stepping a detour page.
    NotOurs,
    /// Single-step completed on `page`.
    Completed {
        /// 4 KiB-aligned page that was single-stepped.
        page: PhysAddr,
        /// Whether the page's step refcount dropped `1 -> 0` and the caller
        /// must call `set_execute(page, false)` + barrier.
        deny_execute: bool,
        /// Whether `RFLAGS.TF` must be cleared (guest did not have `TF` set).
        clear_tf: bool,
        /// Updated `DR6` to store into the VMCB save area.
        new_dr6: u64,
        /// Whether a guest-owned `#DB` condition remains to be delivered.
        deliver_guest_db: bool,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PendingStep {
    page: PhysAddr,
    guest_tf: bool,
}

/// Per-processor single-step state for NPT execute-trap detours.
#[derive(Debug, Default)]
pub struct Cpu {
    stepping: Option<PendingStep>,
}

impl Cpu {
    /// Fresh per-vCPU state with no active single-step.
    #[must_use]
    pub const fn new() -> Self {
        Self { stepping: None }
    }

    /// Whether this processor is currently single-stepping a detour page and
    /// therefore requires `#DB` interception.
    #[must_use]
    #[inline]
    pub const fn is_stepping(&self) -> bool {
        self.stepping.is_some()
    }

    /// Handles an instruction-fetch NPF on a potentially detour-trapped page.
    pub fn fetch_fault<M: GuestMemory>(&mut self, frame: &FetchFrame, mem: &M) -> FetchOutcome {
        if !any_active() {
            return FetchOutcome::NotOurs;
        }
        let page = frame.gpa.align_down(PAGE_SIZE);
        let mut reg = REGISTRY.write();
        if !reg.pages.iter().flatten().any(|state| state.page == page) {
            return FetchOutcome::NotOurs;
        }

        // Check if RIP matches a hooked entry point in kernel mode.
        if frame.cpl == 0
            && let Some((index, entry)) = reg
                .slots
                .iter()
                .enumerate()
                .find_map(|(i, s)| s.filter(|e| e.address == frame.rip).map(|e| (i, e)))
        {
            COUNTERS[index].hits.fetch_add(1, Ordering::Relaxed);
            match entry.kind {
                DetourKind::Override => {
                    let mut ret_bytes = [0_u8; 8];
                    if mem.read(frame.rsp, &mut ret_bytes) {
                        let return_rip = u64::from_le_bytes(ret_bytes);
                        if is_canonical_nonzero(return_rip) {
                            return FetchOutcome::Return {
                                rax: entry.param,
                                rip: return_rip,
                                rsp: frame.rsp.wrapping_add(8),
                            };
                        }
                    }
                    COUNTERS[index].errors.fetch_add(1, Ordering::Relaxed);
                }
                DetourKind::Redirect => {
                    return FetchOutcome::Redirect { rip: entry.param };
                }
                DetourKind::CountOnly => {}
            }
        } else if let Some(index) = reg
            .slots
            .iter()
            .position(|s| s.is_some_and(|e| e.page == page))
        {
            COUNTERS[index]
                .pass_throughs
                .fetch_add(1, Ordering::Relaxed);
        }

        let Some(allow_execute) = reg.begin_step(page) else {
            return FetchOutcome::NotOurs;
        };
        let guest_tf = self
            .stepping
            .map_or((frame.rflags & RFLAGS_TF) != 0, |prev| prev.guest_tf);
        self.stepping = Some(PendingStep { page, guest_tf });
        FetchOutcome::SingleStep {
            page,
            allow_execute,
        }
    }

    /// Completes an active detour single-step on `#DB` exit.
    pub fn debug_step(&mut self, dr6: u64) -> StepOutcome {
        let Some(pending) = self.stepping.take() else {
            return StepOutcome::NotOurs;
        };
        let deny_execute = REGISTRY.write().finish_step(pending.page);
        let other_guest_bits = (dr6 & !DR6_BS) & DR6_CONDITIONS;
        let deliver_guest_db = pending.guest_tf || other_guest_bits != 0;
        let new_dr6 = if pending.guest_tf {
            dr6
        } else {
            (dr6 & !DR6_BS) | DR6_RESET
        };
        StepOutcome::Completed {
            page: pending.page,
            deny_execute,
            clear_tf: !pending.guest_tf,
            new_dr6,
            deliver_guest_db,
        }
    }
}

const fn is_canonical_nonzero(address: u64) -> bool {
    if address == 0 {
        return false;
    }
    let top = address >> 47;
    top == 0 || top == 0x1_FFFF
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use hypercall::{DetourInstall, DetourKind, DetourRemove};
    use spin::Mutex;
    use x86_64::PhysAddr;

    use super::{
        Cpu, DR6_BS, DR6_RESET, FetchFrame, FetchOutcome, GuestMemory, RFLAGS_TF, StepOutcome,
        clear, dump, install, is_trapped_page, remove,
    };

    /// Serializes tests that touch the process-wide global detour registry.
    static TEST_LOCK: Mutex<()> = Mutex::new(());

    #[derive(Default)]
    struct MockMemory {
        bytes: BTreeMap<u64, u8>,
    }

    impl MockMemory {
        fn put(&mut self, va: u64, data: &[u8]) {
            for (offset, &byte) in data.iter().enumerate() {
                self.bytes.insert(va + offset as u64, byte);
            }
        }
    }

    impl GuestMemory for MockMemory {
        fn read(&self, va: u64, out: &mut [u8]) -> bool {
            for (offset, slot) in out.iter_mut().enumerate() {
                let Some(&byte) = self.bytes.get(&(va + offset as u64)) else {
                    return false;
                };
                *slot = byte;
            }
            true
        }
    }

    #[test]
    fn install_remove_and_page_refcount() {
        let _guard = TEST_LOCK.lock();
        let _ = clear();

        let page = PhysAddr::new(0x0010_0000);
        let fn1 = 0xffff_f800_0010_0010_u64;
        let fn2 = 0xffff_f800_0010_0100_u64;

        let p1 = install(
            &DetourInstall {
                address: fn1,
                kind: DetourKind::Override.bits(),
                flags: 0,
                param: 0,
            },
            page,
        )
        .expect("install fn1");
        assert_eq!(p1.protect_page, Some(page));
        assert!(is_trapped_page(page));

        // Second hook on the same 4 KiB page reuses existing NX protection.
        let p2 = install(
            &DetourInstall {
                address: fn2,
                kind: DetourKind::CountOnly.bits(),
                flags: 0,
                param: 0,
            },
            page,
        )
        .expect("install fn2");
        assert_eq!(p2.protect_page, None);

        let snap = dump(0, 0, 0, 1);
        assert_eq!(snap.active, 2);
        assert_eq!(snap.pages, 1);

        // Removing fn1 keeps the page protected because fn2 is still active.
        let r1 = remove(&DetourRemove { address: fn1 }).expect("remove fn1");
        assert_eq!(r1.release_page, None);
        assert!(is_trapped_page(page));

        // Removing fn2 releases the page.
        let r2 = remove(&DetourRemove { address: fn2 }).expect("remove fn2");
        assert_eq!(r2.release_page, Some(page));
        assert!(!is_trapped_page(page));
    }

    #[test]
    fn override_and_redirect_do_not_single_step() {
        let _guard = TEST_LOCK.lock();
        let _ = clear();

        let page = PhysAddr::new(0x0020_0000);
        let fn_override = 0xffff_f800_0020_0000_u64;
        let fn_redirect = 0xffff_f800_0020_0080_u64;
        let handler_va = 0xffff_f800_0090_0000_u64;
        let ret_va = 0xffff_f800_0030_0040_u64;
        let rsp = 0xffff_8000_0000_4000_u64;

        install(
            &DetourInstall {
                address: fn_override,
                kind: DetourKind::Override.bits(),
                flags: 0,
                param: 0xC000_0022,
            },
            page,
        )
        .expect("install override");
        install(
            &DetourInstall {
                address: fn_redirect,
                kind: DetourKind::Redirect.bits(),
                flags: 0,
                param: handler_va,
            },
            page,
        )
        .expect("install redirect");

        let mut mem = MockMemory::default();
        mem.put(rsp, &ret_va.to_le_bytes());

        let mut cpu = Cpu::new();
        let out_override = cpu.fetch_fault(
            &FetchFrame {
                rip: fn_override,
                rsp,
                rflags: 0x202,
                gpa: page,
                cpl: 0,
            },
            &mem,
        );
        assert_eq!(
            out_override,
            FetchOutcome::Return {
                rax: 0xC000_0022,
                rip: ret_va,
                rsp: rsp + 8,
            }
        );
        assert!(!cpu.is_stepping());

        let out_redirect = cpu.fetch_fault(
            &FetchFrame {
                rip: fn_redirect,
                rsp,
                rflags: 0x202,
                gpa: page + 0x80_u64,
                cpl: 0,
            },
            &mem,
        );
        assert_eq!(out_redirect, FetchOutcome::Redirect { rip: handler_va });
        assert!(!cpu.is_stepping());

        let _ = clear();
    }

    #[test]
    fn smp_passthrough_single_step_refcount_and_guest_tf() {
        let _guard = TEST_LOCK.lock();
        let _ = clear();

        let page = PhysAddr::new(0x0030_0000);
        let hooked_va = 0xffff_f800_0030_0000_u64;
        let sibling_va = 0xffff_f800_0030_0200_u64;

        install(
            &DetourInstall {
                address: hooked_va,
                kind: DetourKind::CountOnly.bits(),
                flags: 0,
                param: 0,
            },
            page,
        )
        .expect("install");

        let mem = MockMemory::default();
        let mut cpu0 = Cpu::new();
        let mut cpu1 = Cpu::new();

        // CPU 0 fetches a sibling function on the same page: 0 -> 1 allows execute.
        assert_eq!(
            cpu0.fetch_fault(
                &FetchFrame {
                    rip: sibling_va,
                    rsp: 0xffff_8000_0000_1000,
                    rflags: 0x202,
                    gpa: page + 0x200_u64,
                    cpl: 0,
                },
                &mem,
            ),
            FetchOutcome::SingleStep {
                page,
                allow_execute: true,
            }
        );

        // CPU 1 also fetches on the same page (with guest TF already set): 1 -> 2.
        assert_eq!(
            cpu1.fetch_fault(
                &FetchFrame {
                    rip: sibling_va + 4,
                    rsp: 0xffff_8000_0000_2000,
                    rflags: 0x202 | RFLAGS_TF,
                    gpa: page + 0x204_u64,
                    cpl: 0,
                },
                &mem,
            ),
            FetchOutcome::SingleStep {
                page,
                allow_execute: false,
            }
        );

        // CPU 0 finishes single-step: 2 -> 1, must NOT re-deny execute yet.
        assert_eq!(
            cpu0.debug_step(DR6_RESET | DR6_BS),
            StepOutcome::Completed {
                page,
                deny_execute: false,
                clear_tf: true,
                new_dr6: DR6_RESET,
                deliver_guest_db: false,
            }
        );

        // CPU 1 finishes single-step: 1 -> 0, restores NX and preserves guest TF/#DB.
        assert_eq!(
            cpu1.debug_step(DR6_RESET | DR6_BS),
            StepOutcome::Completed {
                page,
                deny_execute: true,
                clear_tf: false,
                new_dr6: DR6_RESET | DR6_BS,
                deliver_guest_db: true,
            }
        );

        let _ = clear();
    }
}
