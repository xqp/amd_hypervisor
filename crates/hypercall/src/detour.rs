//! NPT execute-trap (`NX=1`) kernel-function detours managed over hypercall.
//!
//! Up to [`DETOUR_SLOTS`] kernel-function entry addresses may be hooked at once
//! without modifying any byte of guest code: the hypervisor marks each hooked
//! function's 4 KiB guest physical page non-executable in the nested page
//! tables so reads and writes run natively while instruction fetches exit into
//! the hypervisor.

use bitflags::bitflags;

use crate::{Dump, DumpHeader, Wire};

/// Maximum number of concurrent NPT execute-trap function detours.
pub const DETOUR_SLOTS: usize = 32;

bitflags! {
    /// Which sections of [`DetourDump`] the host filled in.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    #[repr(transparent)]
    pub struct DetourPresent: u64 {
        /// The `slots` table, `active` hook count, and `pages` count are populated.
        const SLOTS = 1 << 0;
    }
}

/// Action performed when a guest fetches the entry point of an installed
/// detour.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum DetourKind {
    /// Counts entry hits and lets the original instruction execute via
    /// single-step.
    CountOnly = 1,
    /// Skips the function completely, writing `param` into `RAX` and popping
    /// the return address from `[RSP]` (`RSP += 8`).
    Override = 2,
    /// Redirects execution by setting `RIP` to the guest kernel handler at
    /// `param`.
    Redirect = 3,
}

impl DetourKind {
    /// Returns the wire discriminant for this detour action.
    #[must_use]
    pub const fn bits(self) -> u32 {
        self as u32
    }

    /// Decodes a wire discriminant, or `None` if unknown.
    #[must_use]
    pub const fn from_bits(bits: u32) -> Option<Self> {
        match bits {
            1 => Some(Self::CountOnly),
            2 => Some(Self::Override),
            3 => Some(Self::Redirect),
            _ => None,
        }
    }
}

/// Canonical 48-bit non-zero x86-64 virtual address check.
const fn is_canonical_nonzero(address: u64) -> bool {
    if address == 0 {
        return false;
    }
    let top = address >> 47;
    top == 0 || top == 0x1_FFFF
}

/// Input block for [`Command::DETOUR_INSTALL`](crate::Command::DETOUR_INSTALL).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C, align(8))]
pub struct DetourInstall {
    /// Canonical kernel virtual address of the function entry point.
    pub address: u64,
    /// [`DetourKind`] discriminant specifying how hits are handled.
    pub kind: u32,
    /// Reserved for future flags; must be zero.
    pub flags: u32,
    /// Action parameter: return value for [`DetourKind::Override`], canonical
    /// target VA for [`DetourKind::Redirect`], or zero for
    /// [`DetourKind::CountOnly`].
    pub param: u64,
}

impl DetourInstall {
    /// Validates `address`, `kind`, `flags`, and `param`.
    #[must_use]
    pub const fn valid(&self) -> bool {
        if self.flags != 0 || !is_canonical_nonzero(self.address) {
            return false;
        }
        match DetourKind::from_bits(self.kind) {
            Some(DetourKind::CountOnly) => self.param == 0,
            Some(DetourKind::Override) => true,
            Some(DetourKind::Redirect) => is_canonical_nonzero(self.param),
            None => false,
        }
    }

    /// Decodes a [`DetourInstall`] from its native-endian wire bytes.
    #[must_use]
    pub const fn from_wire(bytes: &[u8; size_of::<Self>()]) -> Self {
        let address = u64::from_ne_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]);
        let kind = u32::from_ne_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let flags = u32::from_ne_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let param = u64::from_ne_bytes([
            bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
        ]);
        Self {
            address,
            kind,
            flags,
            param,
        }
    }
}

impl Wire for DetourInstall {}

/// Input block for [`Command::DETOUR_REMOVE`](crate::Command::DETOUR_REMOVE).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C, align(8))]
pub struct DetourRemove {
    /// Canonical kernel virtual address of the detour to remove.
    pub address: u64,
}

impl DetourRemove {
    /// Validates that `address` is non-zero and canonical x86-64.
    #[must_use]
    pub const fn valid(&self) -> bool {
        is_canonical_nonzero(self.address)
    }

    /// Decodes a [`DetourRemove`] from its native-endian wire bytes.
    #[must_use]
    pub const fn from_wire(bytes: &[u8; size_of::<Self>()]) -> Self {
        Self {
            address: u64::from_ne_bytes(*bytes),
        }
    }
}

impl Wire for DetourRemove {}

/// Telemetry and configuration for one NPT execute-trap detour slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C, align(8))]
pub struct DetourSlot {
    /// Target virtual address, or zero when the slot is unused.
    pub address: u64,
    /// Page-aligned guest physical address currently NX-trapped, or zero when
    /// unused.
    pub gpa: u64,
    /// Action parameter (`Override` return value or `Redirect` target VA).
    pub param: u64,
    /// [`DetourKind`] discriminant, or zero when unused.
    pub kind: u32,
    /// Padding to keep eight-byte alignment explicit and zeroed.
    pub reserved: u32,
    /// Entry hits observed at `address`.
    pub hits: u64,
    /// Non-hooked instructions single-stepped on the same 4 KiB page.
    pub pass_throughs: u64,
    /// Errors encountered while performing the detour action.
    pub errors: u64,
}

impl DetourSlot {
    /// An unused slot with all fields zero.
    #[must_use]
    pub const fn zeroed() -> Self {
        Self {
            address: 0,
            gpa: 0,
            param: 0,
            kind: 0,
            reserved: 0,
            hits: 0,
            pass_throughs: 0,
            errors: 0,
        }
    }
}

/// Snapshot of all NPT execute-trap detour slots and their counters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C, align(8))]
pub struct DetourDump {
    /// Standard hypercall dump header carrying version and byte size.
    pub header: DumpHeader<DetourPresent>,
    /// Number of currently occupied slots (`0..=DETOUR_SLOTS`).
    pub active: u32,
    /// Number of distinct 4 KiB guest physical pages currently NX-trapped.
    pub pages: u32,
    /// Fixed array of detour slots.
    pub slots: [DetourSlot; DETOUR_SLOTS],
}

impl DetourDump {
    /// A zeroed dump ready to receive a host reply.
    #[must_use]
    pub fn zeroed() -> Self {
        Self {
            header: DumpHeader::default(),
            active: 0,
            pages: 0,
            slots: [DetourSlot::zeroed(); DETOUR_SLOTS],
        }
    }
}

impl Wire for DetourDump {}

impl Dump for DetourDump {
    type Present = DetourPresent;

    const MAGIC: u64 = u64::from_le_bytes(*b"PULZDT01");

    fn header(&self) -> &DumpHeader<Self::Present> {
        &self.header
    }
}

const _: () = {
    assert!(size_of::<DetourInstall>() == 24);
    assert!(size_of::<DetourRemove>() == 8);
    assert!(size_of::<DetourSlot>() == 56);
};
