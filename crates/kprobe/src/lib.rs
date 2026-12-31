//! Hardware-breakpoint kernel-function interception (`DR0`–`DR3`) with
//! virtualized guest debug registers.
//!
//! Up to [`KPROBE_SLOTS`] persistent kernel-function entry breakpoints sit in
//! hardware `DR0`–`DR2`, while `DR3` is reserved per processor for transient
//! return breakpoints. No byte of guest code is ever modified, keeping the
//! mechanism invisible to `PatchGuard` (KPP) and HVCI across both L1 and nested
//! L2 guests.
//!
//! # Fast path when idle
//!
//! Until a hook is installed, [`any_active`] is a single relaxed atomic load
//! returning `false`, so neither L1 nor L2 pays any `#DB` or `MOV DR`
//! interception overhead.
//!
//! # Debug-register virtualization
//!
//! While hooks are active, each processor's [`Cpu`] shadows the guest's
//! `DR0`–`DR3`, `DR6`, and `DR7`. Guest `MOV DR` reads return the shadowed
//! values with L0's breakpoint addresses and enable bits hidden; guest writes
//! update the shadow (and hardware directly for slots L0 does not own). On
//! `#DB`, L0 breakpoint triggers are separated from guest debug conditions
//! (`BS`, `BD`, guest-owned `B0`–`B3`), handled in-place, and resumed with
//! `RFLAGS.RF = 1` so the intercepted instruction completes without
//! single-stepping.

#![no_std]

#[cfg(test)]
extern crate std;

#[cfg(test)]
mod bench;
pub mod nvidia;

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use hypercall::{
    DumpHeader, KPROBE_SLOTS, KprobeDump, KprobeInstall, KprobeKind, KprobePresent, KprobeRemove,
    KprobeSlot,
};
use spin::RwLock;
use spoof::Seed;

use crate::nvidia::{ReturnTarget, RewriteOutcome};

/// Fixed-1 reserved bits of architectural `DR6` at reset.
pub const DR6_RESET: u64 = 0xFFFF_0FF0;

/// Architectural `DR7` reset value (bit 10 fixed 1).
pub const DR7_RESET: u64 = 0x0000_0400;

/// `DR7.GD` (bit 13): General Detect Enable.
const DR7_GD: u64 = 1 << 13;

/// `DR6.BD` (bit 13): debug register access detected.
const DR6_BD: u64 = 1 << 13;

/// `DR6` condition bits (`B0`–`B3`, `BD`, `BS`, `BT`).
const DR6_CONDITIONS: u64 = 0xE00F;

/// `RFLAGS.RF` (bit 16): resume flag suppressing instruction-breakpoint
/// re-fire.
pub const RFLAGS_RF: u64 = 1 << 16;

/// Hardware breakpoint slot index reserved for transient per-vCPU return traps.
pub const RETURN_SLOT: usize = 3;

/// Bit mask for the `B0`–`B3` breakpoint-hit flags in `DR6`.
const fn dr6_slot_bit(slot: usize) -> u64 {
    1_u64 << slot
}

/// Mask of all `DR7` bits owned by breakpoint slot `slot` (`L`, `G`, `RW`,
/// `LEN`).
#[must_use]
pub const fn dr7_slot_mask(slot: usize) -> u64 {
    (0b11_u64 << (slot * 2)) | (0b1111_u64 << (16 + slot * 4))
}

/// `DR7` bits enabling an instruction-execution breakpoint on `slot`
/// (`L=1, G=1, RW=00, LEN=00`).
#[must_use]
pub const fn dr7_slot_exec(slot: usize) -> u64 {
    0b11_u64 << (slot * 2)
}

/// Reads and validates a non-zero canonical 48-bit return address from `[rsp]`.
fn read_return_address<M: GuestMemory>(rsp: u64, mem: &M) -> Option<u64> {
    let mut ret_bytes = [0_u8; 8];
    if !mem.read(rsp, &mut ret_bytes) {
        return None;
    }
    let return_rip = u64::from_le_bytes(ret_bytes);
    if return_rip != 0 && (return_rip >> 47 == 0 || return_rip >> 47 == 0x1_FFFF) {
        Some(return_rip)
    } else {
        None
    }
}

/// Guest linear-memory reads and writes used by entry/return handlers.
///
/// Abstracted as a trait so every handler, unit test, and benchmark runs
/// natively on the host without needing a live VMCB or NPT.
pub trait GuestMemory {
    /// Reads `out.len()` bytes starting at guest virtual address `va`.
    fn read(&self, va: u64, out: &mut [u8]) -> bool;

    /// Writes `data` starting at guest virtual address `va`.
    fn write(&mut self, va: u64, data: &[u8]) -> bool;
}

/// One registered slot in the global table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Entry {
    address: u64,
    kind: KprobeKind,
    param: u64,
}

/// Per-slot lock-free counters updated directly on the `#DB` exit path.
struct SlotCounters {
    hits: AtomicU64,
    rewrites: AtomicU64,
    errors: AtomicU64,
}

impl SlotCounters {
    const fn new() -> Self {
        Self {
            hits: AtomicU64::new(0),
            rewrites: AtomicU64::new(0),
            errors: AtomicU64::new(0),
        }
    }

    fn reset(&self) {
        self.hits.store(0, Ordering::Relaxed);
        self.rewrites.store(0, Ordering::Relaxed);
        self.errors.store(0, Ordering::Relaxed);
    }
}

/// Global lock-protected slot descriptors; hot paths read the per-vCPU cache
/// and only refresh when `GENERATION` advances.
static SLOTS: RwLock<[Option<Entry>; KPROBE_SLOTS]> = RwLock::new([None; KPROBE_SLOTS]);

/// Lock-free telemetry counters indexed by slot.
static COUNTERS: [SlotCounters; KPROBE_SLOTS] = [
    SlotCounters::new(),
    SlotCounters::new(),
    SlotCounters::new(),
];

/// Monotonic generation bumped on every `install` or `clear`.
static GENERATION: AtomicU64 = AtomicU64::new(0);

/// Number of occupied entry slots (`0..=KPROBE_SLOTS`).
static ACTIVE: AtomicU32 = AtomicU32::new(0);

/// Whether at least one kernel-function hook is currently installed.
#[must_use]
#[inline]
pub fn any_active() -> bool {
    ACTIVE.load(Ordering::Relaxed) != 0
}

/// Current registry generation.
#[must_use]
#[inline]
pub fn generation() -> u64 {
    GENERATION.load(Ordering::Acquire)
}

/// Installs or updates a kernel-function hook from `spec`.
///
/// Re-installing at an already-registered address updates its handler in place.
/// Returns `Ok(slot_index)` on success, or `Err(InstallError)` if `spec` is
/// invalid or all [`KPROBE_SLOTS`] slots are occupied.
///
/// # Errors
///
/// [`InstallError::Invalid`] for a non-canonical address, unknown kind, or
/// nonzero flags; [`InstallError::Full`] when all three entry slots hold other
/// addresses.
pub fn install(spec: &KprobeInstall) -> Result<usize, InstallError> {
    if !spec.valid() {
        return Err(InstallError::Invalid);
    }
    let kind = KprobeKind::from_bits(spec.kind).ok_or(InstallError::Invalid)?;
    let mut table = SLOTS.write();
    if let Some(index) = table
        .iter()
        .position(|slot| slot.is_some_and(|e| e.address == spec.address))
    {
        table[index] = Some(Entry {
            address: spec.address,
            kind,
            param: spec.param,
        });
        COUNTERS[index].reset();
        GENERATION.fetch_add(1, Ordering::Release);
        return Ok(index);
    }
    let index = table
        .iter()
        .position(Option::is_none)
        .ok_or(InstallError::Full)?;
    table[index] = Some(Entry {
        address: spec.address,
        kind,
        param: spec.param,
    });
    COUNTERS[index].reset();
    let count = table.iter().filter(|slot| slot.is_some()).count();
    ACTIVE.store(u32::try_from(count).unwrap_or(0), Ordering::Release);
    GENERATION.fetch_add(1, Ordering::Release);
    Ok(index)
}

/// Removes the installed kernel-function hook matching `spec.address`.
///
/// Returns `Ok(slot_index)` when a slot was cleared.
///
/// # Errors
///
/// [`RemoveError::Invalid`] for a non-canonical or zero address;
/// [`RemoveError::NotFound`] when no slot holds `spec.address`.
pub fn remove(spec: &KprobeRemove) -> Result<usize, RemoveError> {
    if !spec.valid() {
        return Err(RemoveError::Invalid);
    }
    let mut table = SLOTS.write();
    let index = table
        .iter()
        .position(|slot| slot.is_some_and(|e| e.address == spec.address))
        .ok_or(RemoveError::NotFound)?;
    table[index] = None;
    COUNTERS[index].reset();
    let count = table.iter().filter(|slot| slot.is_some()).count();
    ACTIVE.store(u32::try_from(count).unwrap_or(0), Ordering::Release);
    GENERATION.fetch_add(1, Ordering::Release);
    Ok(index)
}

/// Removes every installed kernel-function hook and resets slot counters.
pub fn clear() {
    let mut table = SLOTS.write();
    for (index, slot) in table.iter_mut().enumerate() {
        *slot = None;
        COUNTERS[index].reset();
    }
    ACTIVE.store(0, Ordering::Release);
    GENERATION.fetch_add(1, Ordering::Release);
}

/// Snapshots all slots and counters into a [`KprobeDump`], stamped with the
/// caller's processor header fields.
#[must_use]
pub fn dump(cpu_index: u32, apic_id: u32, cpl: u32, processors: u32) -> KprobeDump {
    let table = SLOTS.read();
    let mut out = KprobeDump {
        header: DumpHeader::new::<KprobeDump>(
            KprobePresent::SLOTS,
            cpu_index,
            apic_id,
            cpl,
            processors,
        ),
        active: 0,
        reserved: 0,
        slots: [KprobeSlot::zeroed(); KPROBE_SLOTS],
    };
    for (index, entry) in table.iter().enumerate() {
        if let Some(entry) = entry {
            out.active += 1;
            out.slots[index] = KprobeSlot {
                address: entry.address,
                param: entry.param,
                kind: entry.kind as u32,
                reserved: 0,
                hits: COUNTERS[index].hits.load(Ordering::Relaxed),
                rewrites: COUNTERS[index].rewrites.load(Ordering::Relaxed),
                errors: COUNTERS[index].errors.load(Ordering::Relaxed),
            };
        }
    }
    out
}

/// Why [`install`] refused a hook specification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InstallError {
    /// Address, kind, or flags failed validation.
    Invalid,
    /// All [`KPROBE_SLOTS`] entry slots are already occupied.
    Full,
}

/// Why [`remove`] refused a hook removal request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RemoveError {
    /// Address failed canonical validation.
    Invalid,
    /// No active slot holds the requested address.
    NotFound,
}

/// Hardware debug-register programming derived for the active vCPU entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HardwarePlan {
    /// Values to load into hardware `DR0`–`DR3`.
    pub dr: [u64; 4],
    /// Bitmask of slots `0..4` owned by L0 (`bit i == 1` → L0 owns `DRi`).
    pub l0_slots: u8,
    /// `DR7` bitmask cleared from guest `DR7` before applying `dr7_bits`.
    pub dr7_mask: u64,
    /// `DR7` enable bits forced on by L0.
    pub dr7_bits: u64,
    /// Whether `#DB` and `MOV DR` intercepts must be armed in the active VMCB.
    pub intercept: bool,
}

impl HardwarePlan {
    /// Computes the effective `DR7` written to the active VMCB from the guest's
    /// shadowed `guest_dr7`.
    #[must_use]
    pub const fn effective_dr7(&self, guest_dr7: u64) -> u64 {
        ((guest_dr7 & !self.dr7_mask) | self.dr7_bits) | DR7_RESET
    }

    /// Strips L0's `DR7` bits when reflecting an L2 exit back into L1's VMCB,
    /// restoring the guest's shadowed bits for L0-owned slots.
    #[must_use]
    pub const fn visible_dr7(&self, actual_dr7: u64, guest_dr7: u64) -> u64 {
        (actual_dr7 & !self.dr7_mask) | (guest_dr7 & self.dr7_mask)
    }
}

/// Architectural exception raised by an invalid guest `MOV DR` access.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DrFault {
    /// `#GP(0)` (e.g. `CPL != 0`, or reserved upper 32 bits written to
    /// `DR6`/`DR7`).
    GeneralProtection,
    /// `#UD` (`DR4`/`DR5` accessed with `CR4.DE == 1`).
    InvalidOpcode,
    /// `#DB` (`DR7.GD == 1` triggered on guest `MOV DR`, with `DR6.BD` set).
    DebugDetect,
}

/// Outcome of emulating a guest `MOV DR` read or write.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DrAccess<T> {
    /// Completed normally with result `T`.
    Ok(T),
    /// Raised an architectural exception.
    Fault(DrFault),
}

/// Hardware update required after a guest `MOV DR` write.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DrWriteEffect {
    /// Shadowed only (slot owned by L0); no hardware register write needed.
    ShadowedOnly,
    /// Write `value` directly to hardware `DR0`–`DR3`.
    HardwareDr {
        /// Hardware debug register index (`0..4`).
        index: u8,
        /// Value written by the guest.
        value: u64,
    },
    /// Write `value` into VMCB `save.dr6`.
    VmcbDr6(u64),
    /// Write effective `DR7` into VMCB `save.dr7`.
    VmcbDr7(u64),
}

/// Snapshot of guest register state delivered on a `#DB` exit.
#[derive(Clone, Copy, Debug)]
pub struct DebugFrame {
    /// Guest `RIP` at the `#DB` exit.
    pub rip: u64,
    /// Guest `RSP` at the `#DB` exit.
    pub rsp: u64,
    /// Guest `CR3` at the `#DB` exit.
    pub cr3: u64,
    /// Guest `RCX` (first Microsoft x64 ABI argument).
    pub rcx: u64,
    /// Guest `RAX` (Microsoft x64 ABI return value).
    pub rax: u64,
    /// Guest `DR6` reported by the VMCB save area.
    pub dr6: u64,
    /// Guest `CPL` (`0` = kernel, `3` = user).
    pub cpl: u8,
}

/// Guest register mutation requested by a kprobe entry action.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegisterMutation {
    /// Resume the intercepted instruction with `RFLAGS.RF = 1`.
    Resume,
    /// Skip the intercepted function: set `RAX`, `RIP` (popped from `[RSP]`),
    /// and `RSP` (`rsp + 8`). Does not set `RFLAGS.RF`.
    Return {
        /// Return value written into `RAX`.
        rax: u64,
        /// Return address popped from `[RSP]`.
        rip: u64,
        /// New stack pointer after popping the return address (`rsp + 8`).
        rsp: u64,
    },
    /// Redirect execution to a guest handler by setting `RIP = rip`.
    /// Does not set `RFLAGS.RF`.
    Redirect {
        /// Canonical target virtual address written into `RIP`.
        rip: u64,
    },
}

/// What the exit handler must do after [`Cpu::debug_exception`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DebugOutcome {
    /// No L0 breakpoint fired; deliver or reflect `#DB` to the guest with
    /// `new_dr6` stored in the VMCB save area.
    GuestOnly {
        /// Updated `DR6` to store into the VMCB save area.
        new_dr6: u64,
    },
    /// At least one L0 breakpoint fired. The caller must store `new_dr6`,
    /// apply `mutation`, re-sync hardware debug registers when
    /// `resync_hardware` is set, and also deliver/reflect `#DB` when
    /// `deliver_guest_db` is set.
    Handled {
        /// Updated `DR6` with L0 breakpoint bits cleared.
        new_dr6: u64,
        /// Register update to apply before resuming the guest.
        mutation: RegisterMutation,
        /// Whether a guest-owned `#DB` condition also fired on this
        /// instruction.
        deliver_guest_db: bool,
        /// Whether `DR3` / `DR7` changed and must be re-synced before `VMRUN`.
        resync_hardware: bool,
    },
}

/// Transient return-breakpoint state armed in hardware `DR3` for one call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PendingReturn {
    slot: usize,
    cr3: u64,
    rsp_after_ret: u64,
    return_rip: u64,
    target: ReturnTarget,
}

/// Per-processor debug-register shadow and kprobe execution state.
#[derive(Debug)]
pub struct Cpu {
    guest_dr: [u64; 4],
    guest_dr6: u64,
    guest_dr7: u64,
    cached_generation: u64,
    cached_slots: [Option<Entry>; KPROBE_SLOTS],
    pending_return: Option<PendingReturn>,
    /// Bitmask of L0-owned hardware `DR0`–`DR3` slots currently armed on this
    /// CPU.
    armed_mask: u8,
    /// Last hardware values programmed by L0, to avoid redundant `MOV DR`
    /// writes.
    armed_dr: [u64; 4],
}

impl Default for Cpu {
    fn default() -> Self {
        Self::new()
    }
}

impl Cpu {
    /// Fresh per-vCPU state with no hooks armed.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            guest_dr: [0; 4],
            guest_dr6: DR6_RESET,
            guest_dr7: DR7_RESET,
            cached_generation: 0,
            cached_slots: [None; KPROBE_SLOTS],
            pending_return: None,
            armed_mask: 0,
            armed_dr: [0; 4],
        }
    }

    /// Whether this CPU currently has any L0 breakpoint armed (entry or
    /// return).
    #[must_use]
    #[inline]
    pub const fn is_armed(&self) -> bool {
        self.armed_mask != 0
    }

    /// Computes the hardware plan for the upcoming `VMRUN`, refreshing the
    /// per-vCPU slot cache only when the global registry generation changes.
    ///
    /// Returns `None` on the idle fast path (no hooks globally and none armed
    /// locally), costing only one relaxed atomic load and one byte check.
    #[inline]
    pub fn plan(&mut self) -> Option<HardwarePlan> {
        if !any_active() && self.armed_mask == 0 && self.pending_return.is_none() {
            return None;
        }
        self.refresh_cache();
        Some(self.build_plan())
    }

    /// Computes the current [`HardwarePlan`] using already-cached slots (useful
    /// in tests and benchmarks without touching global state).
    #[must_use]
    pub fn current_plan(&self) -> HardwarePlan {
        self.build_plan()
    }

    /// Installs a local slot cache directly for isolated unit tests and
    /// benchmarks without mutating the process-wide global registry.
    #[cfg(test)]
    pub(crate) fn set_test_slot(&mut self, index: usize, address: u64, kind: KprobeKind) {
        self.set_test_slot_with_param(index, address, kind, 0);
    }

    #[cfg(test)]
    pub(crate) fn set_test_slot_with_param(
        &mut self,
        index: usize,
        address: u64,
        kind: KprobeKind,
        param: u64,
    ) {
        self.cached_slots[index] = Some(Entry {
            address,
            kind,
            param,
        });
        self.armed_mask |= 1_u8 << index;
        self.armed_dr[index] = address;
    }

    /// Records the hardware values currently loaded on this processor after
    /// applying `plan`, returning the bitmask of `DR0`–`DR3` indices whose
    /// hardware registers actually changed and must be written.
    pub fn commit_plan(&mut self, plan: &HardwarePlan) -> u8 {
        let mut dirty = 0_u8;
        for i in 0..4 {
            let was_armed = (self.armed_mask & (1 << i)) != 0;
            let now_armed = (plan.l0_slots & (1 << i)) != 0;
            if now_armed != was_armed || (now_armed && self.armed_dr[i] != plan.dr[i]) {
                self.armed_dr[i] = plan.dr[i];
                dirty |= 1 << i;
            }
        }
        self.armed_mask = plan.l0_slots;
        dirty
    }

    /// Captures the guest's live `DR0`–`DR3` values once when transitioning
    /// from unarmed to armed so we can restore them cleanly if hooks are
    /// later cleared.
    pub fn seed_guest_dr(&mut self, live_dr: [u64; 4], live_dr6: u64, live_dr7: u64) {
        if self.armed_mask == 0 {
            self.guest_dr = live_dr;
            self.guest_dr6 = live_dr6;
            self.guest_dr7 = live_dr7;
        }
    }

    /// Guest's shadowed `DR7`.
    #[must_use]
    pub const fn guest_dr7(&self) -> u64 {
        self.guest_dr7
    }

    /// Emulates a guest read from debug register `register` (`0..=7`).
    pub fn read_dr(&mut self, register: u8, cpl: u8, cr4_de: bool) -> DrAccess<u64> {
        let canonical = match check_dr_access(
            register,
            cpl,
            cr4_de,
            &mut self.guest_dr7,
            &mut self.guest_dr6,
        ) {
            Ok(reg) => reg,
            Err(fault) => return DrAccess::Fault(fault),
        };
        let value = match canonical {
            0..=3 => self.guest_dr[usize::from(canonical)],
            6 => self.guest_dr6,
            7 => self.guest_dr7,
            _ => 0,
        };
        DrAccess::Ok(value)
    }

    /// Emulates a guest write of `value` to debug register `register`
    /// (`0..=7`).
    pub fn write_dr(
        &mut self,
        register: u8,
        value: u64,
        cpl: u8,
        cr4_de: bool,
    ) -> DrAccess<DrWriteEffect> {
        let canonical = match check_dr_access(
            register,
            cpl,
            cr4_de,
            &mut self.guest_dr7,
            &mut self.guest_dr6,
        ) {
            Ok(reg) => reg,
            Err(fault) => return DrAccess::Fault(fault),
        };
        match canonical {
            0..=3 => {
                let idx = usize::from(canonical);
                self.guest_dr[idx] = value;
                if (self.armed_mask & (1 << idx)) != 0 {
                    DrAccess::Ok(DrWriteEffect::ShadowedOnly)
                } else {
                    self.armed_dr[idx] = value;
                    DrAccess::Ok(DrWriteEffect::HardwareDr {
                        index: canonical,
                        value,
                    })
                }
            }
            6 => {
                if value >> 32 != 0 {
                    return DrAccess::Fault(DrFault::GeneralProtection);
                }
                let normalized = (value & 0xFFFF_FFFF) | 0xFFFF_0FF0;
                self.guest_dr6 = normalized;
                DrAccess::Ok(DrWriteEffect::VmcbDr6(normalized))
            }
            7 => {
                if value >> 32 != 0 {
                    return DrAccess::Fault(DrFault::GeneralProtection);
                }
                let normalized = (value & 0xFFFF_FFFF) | DR7_RESET;
                self.guest_dr7 = normalized;
                let plan = self.build_plan();
                DrAccess::Ok(DrWriteEffect::VmcbDr7(plan.effective_dr7(normalized)))
            }
            _ => DrAccess::Fault(DrFault::InvalidOpcode),
        }
    }

    /// Processes an intercepted `#DB` exception on this processor.
    ///
    /// Runs entry handlers (`DR0`–`DR2`) and return handlers (`DR3`) against
    /// `mem`, updates lock-free slot telemetry, and separates L0 triggers from
    /// any guest-owned debug exception that fired on the same instruction.
    pub fn debug_exception<M: GuestMemory>(
        &mut self,
        frame: &DebugFrame,
        mem: &mut M,
        seed: &Seed,
    ) -> DebugOutcome {
        let l0_b_mask = u64::from(self.armed_mask & 0x0F);
        let l0_hits = frame.dr6 & l0_b_mask;
        let guest_bits = (frame.dr6 & !l0_b_mask) & DR6_CONDITIONS;

        if l0_hits == 0 {
            self.guest_dr6 = (frame.dr6 & !l0_b_mask) | DR6_RESET;
            return DebugOutcome::GuestOnly {
                new_dr6: self.guest_dr6,
            };
        }

        let mut resync_hardware = false;
        let mut mutation = RegisterMutation::Resume;

        // 1. Handle dynamic DR3 return breakpoint first.
        if (l0_hits & dr6_slot_bit(RETURN_SLOT)) != 0
            && let Some(pending) = self.pending_return
            && frame.rip == pending.return_rip
            && frame.cr3 == pending.cr3
            && frame.rsp == pending.rsp_after_ret
        {
            self.pending_return = None;
            resync_hardware = true;
            // STATUS_SUCCESS == 0 in the low 32-bit NTSTATUS word.
            if frame.rax.trailing_zeros() >= 32 {
                match nvidia::rewrite_return(pending.target, mem, seed) {
                    RewriteOutcome::Rewritten => {
                        COUNTERS[pending.slot]
                            .rewrites
                            .fetch_add(1, Ordering::Relaxed);
                    }
                    RewriteOutcome::Unchanged => {}
                    RewriteOutcome::MemoryError => {
                        COUNTERS[pending.slot]
                            .errors
                            .fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }

        // 2. Handle persistent DR0-DR2 entry breakpoints (kernel mode only).
        for (slot, counter) in COUNTERS.iter().enumerate() {
            if (l0_hits & dr6_slot_bit(slot)) == 0 {
                continue;
            }
            let Some(entry) = self.cached_slots[slot] else {
                continue;
            };
            if frame.rip != entry.address || frame.cpl != 0 {
                continue;
            }
            counter.hits.fetch_add(1, Ordering::Relaxed);
            let (slot_resync, slot_mutation) =
                self.dispatch_entry_slot(slot, entry, counter, frame, mem);
            resync_hardware |= slot_resync;
            if slot_mutation != RegisterMutation::Resume {
                mutation = slot_mutation;
            }
        }

        let cleaned_dr6 = (frame.dr6 & !l0_b_mask) | DR6_RESET;
        if guest_bits != 0 {
            self.guest_dr6 = cleaned_dr6;
        }
        DebugOutcome::Handled {
            new_dr6: cleaned_dr6,
            mutation,
            deliver_guest_db: guest_bits != 0,
            resync_hardware,
        }
    }

    fn dispatch_entry_slot<M: GuestMemory>(
        &mut self,
        slot: usize,
        entry: Entry,
        counter: &SlotCounters,
        frame: &DebugFrame,
        mem: &M,
    ) -> (bool, RegisterMutation) {
        match entry.kind {
            KprobeKind::CountOnly => (false, RegisterMutation::Resume),
            KprobeKind::NvidiaDxgkEscapeUuid => {
                if let Some(target) = nvidia::inspect_entry(frame.rcx, mem) {
                    if let Some(return_rip) = read_return_address(frame.rsp, mem) {
                        self.pending_return = Some(PendingReturn {
                            slot,
                            cr3: frame.cr3,
                            rsp_after_ret: frame.rsp.wrapping_add(8),
                            return_rip,
                            target,
                        });
                        return (true, RegisterMutation::Resume);
                    }
                    counter.errors.fetch_add(1, Ordering::Relaxed);
                }
                (false, RegisterMutation::Resume)
            }
            KprobeKind::Override => {
                if let Some(return_rip) = read_return_address(frame.rsp, mem) {
                    counter.rewrites.fetch_add(1, Ordering::Relaxed);
                    (
                        false,
                        RegisterMutation::Return {
                            rax: entry.param,
                            rip: return_rip,
                            rsp: frame.rsp.wrapping_add(8),
                        },
                    )
                } else {
                    counter.errors.fetch_add(1, Ordering::Relaxed);
                    (false, RegisterMutation::Resume)
                }
            }
            KprobeKind::Redirect => {
                counter.rewrites.fetch_add(1, Ordering::Relaxed);
                (false, RegisterMutation::Redirect { rip: entry.param })
            }
        }
    }

    fn refresh_cache(&mut self) {
        let current = generation();
        if self.cached_generation == current {
            return;
        }
        let table = SLOTS.read();
        self.cached_slots = *table;
        self.cached_generation = current;
        if let Some(pending) = self.pending_return
            && self.cached_slots[pending.slot].is_none()
        {
            self.pending_return = None;
        }
    }

    fn build_plan(&self) -> HardwarePlan {
        let mut dr = self.guest_dr;
        let mut l0_slots = 0_u8;
        let mut dr7_mask = 0_u64;
        let mut dr7_bits = 0_u64;

        for (index, entry) in self.cached_slots.iter().enumerate() {
            if let Some(entry) = entry {
                dr[index] = entry.address;
                l0_slots |= 1_u8 << index;
                dr7_mask |= dr7_slot_mask(index);
                dr7_bits |= dr7_slot_exec(index);
            }
        }
        if let Some(pending) = self.pending_return {
            dr[RETURN_SLOT] = pending.return_rip;
            l0_slots |= 1_u8 << RETURN_SLOT;
            dr7_mask |= dr7_slot_mask(RETURN_SLOT);
            dr7_bits |= dr7_slot_exec(RETURN_SLOT);
        }

        HardwarePlan {
            dr,
            l0_slots,
            dr7_mask,
            dr7_bits,
            intercept: l0_slots != 0,
        }
    }
}

/// Validates architectural preconditions for guest `MOV DR` (`CPL`, `CR4.DE`,
/// `DR7.GD`) and resolves `DR4`/`DR5` aliasing when `CR4.DE == 0`.
fn check_dr_access(
    register: u8,
    cpl: u8,
    cr4_de: bool,
    guest_dr7: &mut u64,
    guest_dr6: &mut u64,
) -> Result<u8, DrFault> {
    if cpl != 0 {
        return Err(DrFault::GeneralProtection);
    }
    let canonical = match register {
        0..=3 | 6 | 7 => register,
        4 if !cr4_de => 6,
        5 if !cr4_de => 7,
        _ => return Err(DrFault::InvalidOpcode),
    };
    if (*guest_dr7 & DR7_GD) != 0 {
        *guest_dr7 &= !DR7_GD;
        *guest_dr6 |= DR6_BD;
        return Err(DrFault::DebugDetect);
    }
    Ok(canonical)
}

#[cfg(test)]
mod tests {
    use std::vec::Vec;

    use hypercall::KprobeKind;
    use spoof::Seed;

    use super::{
        Cpu, DR6_BD, DR6_RESET, DR7_GD, DR7_RESET, DebugFrame, DrAccess, DrFault, DrWriteEffect,
        GuestMemory, RETURN_SLOT, dr6_slot_bit, dr7_slot_exec, dr7_slot_mask,
    };
    use crate::nvidia::{
        ASCII_GPU_UUID_LEN, NV2080_CTRL_CMD_GPU_GET_GID_INFO, format_ascii_gpu_uuid,
        parse_ascii_gpu_uuid,
    };

    const SEED: Seed = Seed::new([
        0x4d, 0x17, 0xc9, 0x83, 0x19, 0xf0, 0x9a, 0x00, 0x0b, 0x76, 0xe1, 0x38, 0xa9, 0x54, 0x2c,
        0xdf,
    ]);

    /// Contiguous-region mock guest memory for tests and microbenchmarks.
    #[derive(Default)]
    pub(crate) struct MockMemory {
        regions: Vec<(u64, Vec<u8>)>,
    }

    impl MockMemory {
        pub(crate) fn put(&mut self, va: u64, data: &[u8]) {
            if let Some((_, buf)) = self
                .regions
                .iter_mut()
                .find(|(base, buf)| *base == va && buf.len() == data.len())
            {
                buf.copy_from_slice(data);
                return;
            }
            self.regions.push((va, data.to_vec()));
        }

        pub(crate) fn get(&self, va: u64, len: usize) -> Vec<u8> {
            let mut out = std::vec![0_u8; len];
            let _ = self.read(va, &mut out);
            out
        }
    }

    impl GuestMemory for MockMemory {
        fn read(&self, va: u64, out: &mut [u8]) -> bool {
            let Some(end) = va.checked_add(out.len() as u64) else {
                return false;
            };
            for (base, buf) in &self.regions {
                let region_end = *base + buf.len() as u64;
                if va >= *base && end <= region_end {
                    let offset = usize::try_from(va - *base).unwrap_or(usize::MAX);
                    out.copy_from_slice(&buf[offset..offset + out.len()]);
                    return true;
                }
            }
            false
        }

        fn write(&mut self, va: u64, data: &[u8]) -> bool {
            let Some(end) = va.checked_add(data.len() as u64) else {
                return false;
            };
            for (base, buf) in &mut self.regions {
                let region_end = *base + buf.len() as u64;
                if va >= *base && end <= region_end {
                    let offset = usize::try_from(va - *base).unwrap_or(usize::MAX);
                    buf[offset..offset + data.len()].copy_from_slice(data);
                    return true;
                }
            }
            false
        }
    }

    #[test]
    fn dr_virtualization_hides_l0_breakpoints_and_enforces_architectural_faults() {
        let mut cpu = Cpu::new();
        let hook_va = 0xffff_f800_1234_5678_u64;
        cpu.set_test_slot(0, hook_va, KprobeKind::CountOnly);

        // Usermode MOV DR must #GP(0).
        assert_eq!(
            cpu.read_dr(0, 3, true),
            DrAccess::Fault(DrFault::GeneralProtection)
        );
        // DR4/DR5 with CR4.DE=1 must #UD; with CR4.DE=0 aliases DR6/DR7.
        assert_eq!(
            cpu.read_dr(4, 0, true),
            DrAccess::Fault(DrFault::InvalidOpcode)
        );
        assert_eq!(cpu.read_dr(4, 0, false), DrAccess::Ok(DR6_RESET));
        assert_eq!(cpu.read_dr(5, 0, false), DrAccess::Ok(DR7_RESET));

        // Reading DR0 returns guest's 0, never L0's hook VA.
        assert_eq!(cpu.read_dr(0, 0, true), DrAccess::Ok(0));

        // Writing DR0 (owned by L0) is shadowed without touching hardware DR0.
        assert_eq!(
            cpu.write_dr(0, 0x1111_2222, 0, true),
            DrAccess::Ok(DrWriteEffect::ShadowedOnly)
        );
        assert_eq!(cpu.read_dr(0, 0, true), DrAccess::Ok(0x1111_2222));

        // Writing DR1 (not owned by L0) goes through to hardware.
        assert_eq!(
            cpu.write_dr(1, 0x3333_4444, 0, true),
            DrAccess::Ok(DrWriteEffect::HardwareDr {
                index: 1,
                value: 0x3333_4444,
            })
        );

        // Writing DR7 keeps L0 slot 0 bits forced on in VMCB, while guest reads
        // back only what it wrote.
        let guest_dr7 = DR7_RESET | dr7_slot_exec(1);
        let DrAccess::Ok(DrWriteEffect::VmcbDr7(effective)) = cpu.write_dr(7, guest_dr7, 0, true)
        else {
            panic!("expected VmcbDr7");
        };
        assert_eq!(effective & dr7_slot_mask(0), dr7_slot_exec(0));
        assert_eq!(effective & dr7_slot_mask(1), dr7_slot_exec(1));
        assert_eq!(cpu.read_dr(7, 0, true), DrAccess::Ok(guest_dr7));

        // Upper 32 bits in DR7 must #GP(0).
        assert_eq!(
            cpu.write_dr(7, 1_u64 << 32, 0, true),
            DrAccess::Fault(DrFault::GeneralProtection)
        );

        // DR7.GD triggers #DB with DR6.BD set and clears GD.
        assert!(matches!(
            cpu.write_dr(7, DR7_RESET | DR7_GD, 0, true),
            DrAccess::Ok(DrWriteEffect::VmcbDr7(_))
        ));
        assert_eq!(
            cpu.read_dr(0, 0, true),
            DrAccess::Fault(DrFault::DebugDetect)
        );
        assert_ne!(cpu.guest_dr6 & DR6_BD, 0);
        assert_eq!(cpu.guest_dr7 & DR7_GD, 0);
    }

    #[test]
    fn nvidia_dxgk_escape_rewrites_binary_and_ascii_uuids_identically() {
        let orig_uuid: [u8; 16] = [
            0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0x4d, 0xef, 0x81, 0x23, 0x45, 0x67, 0x89, 0xab,
            0xcd, 0xef,
        ];
        let expected_uuid = spoof::uuid(&orig_uuid, &SEED);
        let mut expected_ascii = [0_u8; ASCII_GPU_UUID_LEN];
        format_ascii_gpu_uuid(&expected_uuid, &mut expected_ascii);

        let entry_va = 0xffff_f801_0000_1000_u64;
        let ret_va = 0xffff_f801_0000_2000_u64;
        let rsp = 0xffff_8000_0001_0000_u64;
        let cr3 = 0x0000_0001_2345_0000_u64;
        let escape_va = 0x0000_0000_0020_0000_u64;
        let priv_va = 0x0000_0000_0021_0000_u64;
        let params_va = 0x0000_0000_0022_0000_u64;

        for is_ascii in [false, true] {
            let mut mem = MockMemory::default();
            // Return address on stack at [RSP].
            mem.put(rsp, &ret_va.to_le_bytes());

            // D3DKMT_ESCAPE header (Type = 0, pPrivateDriverData = priv_va, size = 64).
            let mut escape = [0_u8; 0x20];
            escape[0x10..0x18].copy_from_slice(&priv_va.to_le_bytes());
            escape[0x18..0x1C].copy_from_slice(&64_u32.to_le_bytes());
            mem.put(escape_va, &escape);

            // Private buffer with 16-byte NVIDIA prefix + NVOS54_PARAMETERS.
            let mut priv_buf = [0_u8; 64];
            priv_buf[0..4].copy_from_slice(b"NVDA");
            // cmd at offset 24, params at 32, paramsSize at 40.
            priv_buf[24..28].copy_from_slice(&NV2080_CTRL_CMD_GPU_GET_GID_INFO.to_le_bytes());
            priv_buf[32..40].copy_from_slice(&params_va.to_le_bytes());
            priv_buf[40..44].copy_from_slice(&268_u32.to_le_bytes());
            mem.put(priv_va, &priv_buf);

            // Prepare NV2080_CTRL_GPU_GET_GID_INFO_PARAMS (filled by driver before return).
            let mut params = [0_u8; 268];
            if is_ascii {
                params[8..12].copy_from_slice(&41_u32.to_le_bytes());
                format_ascii_gpu_uuid(&orig_uuid, &mut params[12..12 + ASCII_GPU_UUID_LEN]);
            } else {
                params[8..12].copy_from_slice(&16_u32.to_le_bytes());
                params[12..28].copy_from_slice(&orig_uuid);
            }
            mem.put(params_va, &params);

            let mut cpu = Cpu::new();
            cpu.set_test_slot(0, entry_va, KprobeKind::NvidiaDxgkEscapeUuid);

            // 1. Entry #DB hit -> arms DR3 return trap.
            let entry_outcome = cpu.debug_exception(
                &DebugFrame {
                    rip: entry_va,
                    rsp,
                    cr3,
                    rcx: escape_va,
                    rax: 0,
                    dr6: DR6_RESET | dr6_slot_bit(0),
                    cpl: 0,
                },
                &mut mem,
                &SEED,
            );
            assert_eq!(
                entry_outcome,
                super::DebugOutcome::Handled {
                    new_dr6: DR6_RESET,
                    mutation: super::RegisterMutation::Resume,
                    deliver_guest_db: false,
                    resync_hardware: true,
                }
            );

            let plan = cpu.current_plan();
            cpu.commit_plan(&plan);
            assert_eq!(plan.dr[RETURN_SLOT], ret_va);

            // 2. Return #DB hit on DR3 -> rewrites params buffer.
            let ret_outcome = cpu.debug_exception(
                &DebugFrame {
                    rip: ret_va,
                    rsp: rsp + 8,
                    cr3,
                    rcx: 0,
                    rax: 0, // STATUS_SUCCESS
                    dr6: DR6_RESET | dr6_slot_bit(RETURN_SLOT),
                    cpl: 0,
                },
                &mut mem,
                &SEED,
            );
            assert_eq!(
                ret_outcome,
                super::DebugOutcome::Handled {
                    new_dr6: DR6_RESET,
                    mutation: super::RegisterMutation::Resume,
                    deliver_guest_db: false,
                    resync_hardware: true,
                }
            );

            let after = mem.get(params_va, 268);
            if is_ascii {
                assert_eq!(&after[12..12 + ASCII_GPU_UUID_LEN], &expected_ascii);
                assert_eq!(
                    parse_ascii_gpu_uuid(&after[12..12 + ASCII_GPU_UUID_LEN]),
                    Some(expected_uuid)
                );
            } else {
                assert_eq!(&after[12..28], &expected_uuid);
            }
        }
    }

    #[test]
    fn guest_single_step_db_coexists_with_l0_breakpoint() {
        let mut cpu = Cpu::new();
        let entry_va = 0xffff_f800_0000_3000_u64;
        cpu.set_test_slot(0, entry_va, KprobeKind::CountOnly);
        let mut mem = MockMemory::default();

        // Both L0 DR0 and guest BS (bit 14) fire simultaneously.
        let outcome = cpu.debug_exception(
            &DebugFrame {
                rip: entry_va,
                rsp: 0xffff_8000_0000_1000,
                cr3: 0x1000,
                rcx: 0,
                rax: 0,
                dr6: DR6_RESET | dr6_slot_bit(0) | (1 << 14),
                cpl: 0,
            },
            &mut mem,
            &SEED,
        );
        assert_eq!(
            outcome,
            super::DebugOutcome::Handled {
                new_dr6: DR6_RESET | (1 << 14),
                mutation: super::RegisterMutation::Resume,
                deliver_guest_db: true,
                resync_hardware: false,
            }
        );
    }

    #[test]
    fn override_returns_fake_status_and_pops_return_address() {
        let mut cpu = Cpu::new();
        let entry_va = 0xffff_f800_0000_4000_u64;
        let ret_va = 0xffff_f800_0000_4123_u64;
        let rsp = 0xffff_8000_0000_2000_u64;
        let fake_status = 0xC000_0022_u64; // STATUS_ACCESS_DENIED
        cpu.set_test_slot_with_param(0, entry_va, KprobeKind::Override, fake_status);

        let mut mem = MockMemory::default();
        mem.put(rsp, &ret_va.to_le_bytes());

        let outcome = cpu.debug_exception(
            &DebugFrame {
                rip: entry_va,
                rsp,
                cr3: 0x1000,
                rcx: 0,
                rax: 0,
                dr6: DR6_RESET | dr6_slot_bit(0),
                cpl: 0,
            },
            &mut mem,
            &SEED,
        );
        assert_eq!(
            outcome,
            super::DebugOutcome::Handled {
                new_dr6: DR6_RESET,
                mutation: super::RegisterMutation::Return {
                    rax: fake_status,
                    rip: ret_va,
                    rsp: rsp + 8,
                },
                deliver_guest_db: false,
                resync_hardware: false,
            }
        );
    }

    #[test]
    fn redirect_sets_rip_to_guest_handler() {
        let mut cpu = Cpu::new();
        let entry_va = 0xffff_f800_0000_5000_u64;
        let handler_va = 0xffff_f800_0000_9000_u64;
        cpu.set_test_slot_with_param(0, entry_va, KprobeKind::Redirect, handler_va);

        let mut mem = MockMemory::default();
        let outcome = cpu.debug_exception(
            &DebugFrame {
                rip: entry_va,
                rsp: 0xffff_8000_0000_2000,
                cr3: 0x1000,
                rcx: 0,
                rax: 0,
                dr6: DR6_RESET | dr6_slot_bit(0),
                cpl: 0,
            },
            &mut mem,
            &SEED,
        );
        assert_eq!(
            outcome,
            super::DebugOutcome::Handled {
                new_dr6: DR6_RESET,
                mutation: super::RegisterMutation::Redirect { rip: handler_va },
                deliver_guest_db: false,
                resync_hardware: false,
            }
        );
    }
}
