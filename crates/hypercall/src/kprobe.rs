//! Kernel-function hardware-breakpoint intercepts managed over hypercall.
//!
//! Up to [`KPROBE_SLOTS`] kernel-function entry addresses may be installed at
//! once (hardware `DR0`–`DR2`); hardware `DR3` is reserved per processor for
//! dynamic return traps so entry handlers can rewrite output buffers on return.

use bitflags::bitflags;

use crate::{Dump, DumpHeader, Wire};

/// Number of persistent entry-breakpoint slots (`DR0`–`DR2`).
///
/// `DR3` is reserved per processor for transient return breakpoints.
pub const KPROBE_SLOTS: usize = 3;

bitflags! {
    /// Which sections of [`KprobeDump`] the host filled in.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    #[repr(transparent)]
    pub struct KprobePresent: u64 {
        /// The `slots` table and `active` count are populated.
        const SLOTS = 1 << 0;
    }
}

/// Handler attached to an installed kernel-function breakpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum KprobeKind {
    /// Counts entry hits without modifying guest memory.
    CountOnly = 1,
    /// Intercepts `DxgkEscape` / `NtGdiDdDDIEscape` to replace NVIDIA GPU UUIDs
    /// (`NV2080_CTRL_CMD_GPU_GET_GID_INFO` and inline `GPU-...` escapes) using
    /// the machine's seed.
    NvidiaDxgkEscapeUuid = 2,
}

impl KprobeKind {
    /// Returns the wire discriminant for this handler kind.
    #[must_use]
    pub const fn bits(self) -> u32 {
        self as u32
    }

    /// Decodes a wire discriminant, or `None` if unknown.
    #[must_use]
    pub const fn from_bits(bits: u32) -> Option<Self> {
        match bits {
            1 => Some(Self::CountOnly),
            2 => Some(Self::NvidiaDxgkEscapeUuid),
            _ => None,
        }
    }
}

/// Input block for [`Command::KPROBE_INSTALL`](crate::Command::KPROBE_INSTALL).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C, align(8))]
pub struct KprobeInstall {
    /// Canonical kernel virtual address of the function entry point.
    pub address: u64,
    /// [`KprobeKind`] discriminant specifying how hits are handled.
    pub kind: u32,
    /// Reserved for future flags; must be zero.
    pub flags: u32,
}

impl KprobeInstall {
    /// Validates that `address` is non-zero and canonical x86-64, `kind` is
    /// known, and `flags` is zero.
    #[must_use]
    pub const fn valid(&self) -> bool {
        if self.flags != 0 || self.address == 0 || KprobeKind::from_bits(self.kind).is_none() {
            return false;
        }
        // Canonical 48-bit check: top 17 bits must all match bit 47.
        let top = self.address >> 47;
        top == 0 || top == 0x1_FFFF
    }
    /// Decodes a [`KprobeInstall`] from its native-endian wire bytes.
    #[must_use]
    pub const fn from_wire(bytes: &[u8; size_of::<Self>()]) -> Self {
        let address = u64::from_ne_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]);
        let kind = u32::from_ne_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let flags = u32::from_ne_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        Self {
            address,
            kind,
            flags,
        }
    }
}

impl Wire for KprobeInstall {}

/// Telemetry and configuration for one persistent entry-breakpoint slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C, align(8))]
pub struct KprobeSlot {
    /// Target virtual address, or zero when the slot is unused.
    pub address: u64,
    /// [`KprobeKind`] discriminant, or zero when unused.
    pub kind: u32,
    /// Padding to keep eight-byte alignment explicit and zeroed.
    pub reserved: u32,
    /// Entry breakpoint hits observed on this slot.
    pub hits: u64,
    /// Successful output-buffer rewrites performed on return.
    pub rewrites: u64,
    /// Failed reads/writes or parse errors observed on this slot.
    pub errors: u64,
}

impl KprobeSlot {
    /// An unused slot with all fields zero.
    #[must_use]
    pub const fn zeroed() -> Self {
        Self {
            address: 0,
            kind: 0,
            reserved: 0,
            hits: 0,
            rewrites: 0,
            errors: 0,
        }
    }
}

/// Snapshot of all kernel-function breakpoint slots and their counters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C, align(8))]
pub struct KprobeDump {
    /// Standard hypercall dump header carrying version and byte size.
    pub header: DumpHeader<KprobePresent>,
    /// Number of currently occupied slots (`0..=KPROBE_SLOTS`).
    pub active: u32,
    /// Padding to keep eight-byte alignment explicit and zeroed.
    pub reserved: u32,
    /// Fixed array of entry-breakpoint slots.
    pub slots: [KprobeSlot; KPROBE_SLOTS],
}

impl KprobeDump {
    /// A zeroed dump ready to receive a host reply.
    #[must_use]
    pub fn zeroed() -> Self {
        Self {
            header: DumpHeader::default(),
            active: 0,
            reserved: 0,
            slots: [KprobeSlot::zeroed(); KPROBE_SLOTS],
        }
    }
}

impl Wire for KprobeDump {}

impl Dump for KprobeDump {
    type Present = KprobePresent;

    const MAGIC: u64 = u64::from_le_bytes(*b"PULZKP01");

    fn header(&self) -> &DumpHeader<Self::Present> {
        &self.header
    }
}

const _: () = {
    assert!(size_of::<KprobeInstall>() == 16);
    assert!(size_of::<KprobeSlot>() == 40);
};
