//! Snapshot of the hypervisor's in-memory log ring buffer.

use bitflags::bitflags;

use crate::{Dump, DumpHeader, Wire};

/// Maximum number of log bytes returned in a single [`LogDump`] (16 MiB).
pub const LOG_DUMP_BYTES: usize = 16 * 1024 * 1024;

/// What a reader has already consumed, so a [`LogDump`] returns only what came
/// after it.
///
/// A one-shot reader passes `cursor` zero to get everything the ring still
/// holds; a streaming reader passes back the [`LogDump::total_written`] of its
/// previous dump, so each call returns only the bytes written since.
#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct LogRequest {
    /// The `total_written` the reader has already consumed.
    pub cursor: u64,
}

impl LogRequest {
    /// Decodes a [`LogRequest`] from its native-endian wire bytes.
    #[must_use]
    pub const fn from_wire(bytes: &[u8; size_of::<Self>()]) -> Self {
        Self {
            cursor: u64::from_ne_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ]),
        }
    }
}

bitflags! {
    /// Which sections of a [`LogDump`] the host populated.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    #[repr(transparent)]
    pub struct LogPresent: u32 {
        /// The log ring buffer bytes and counters were populated.
        const LOG = 1 << 0;
    }
}

/// Snapshot of the hypervisor's in-memory log ring buffer.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct LogDump {
    /// Common dump header (written last by the host).
    pub header: DumpHeader<LogPresent>,
    /// Monotonic count of all log bytes ever written to the ring buffer.
    pub total_written: u64,
    /// How many bytes written after the request's cursor had already been
    /// overwritten and so are not in `bytes` — the size of the gap a streaming
    /// reader fell behind by. Zero for a one-shot or caught-up reader.
    pub lost: u64,
    /// Number of valid chronological log bytes stored in `bytes[..len]`.
    pub len: u32,
    /// Explicit padding to keep the struct padding-free.
    pub reserved: u32,
    /// Chronological UTF-8 log output (`bytes[..len as usize]`).
    pub bytes: [u8; LOG_DUMP_BYTES],
}

impl Default for LogDump {
    #[expect(
        clippy::large_stack_arrays,
        reason = "callers should allocate LogDump on the heap; Default is provided for Wire/Dump uniformity"
    )]
    fn default() -> Self {
        Self {
            header: DumpHeader::default(),
            total_written: 0,
            lost: 0,
            len: 0,
            reserved: 0,
            bytes: [0; LOG_DUMP_BYTES],
        }
    }
}

impl LogDump {
    /// Returns the valid slice of log bytes populated by the host.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        let len = usize::try_from(self.len).unwrap_or(0).min(LOG_DUMP_BYTES);
        &self.bytes[..len]
    }
}

impl Wire for DumpHeader<LogPresent> {}
impl Wire for LogDump {}
impl Wire for LogRequest {}

impl Dump for LogDump {
    type Present = LogPresent;

    /// `"PULZLOG\0"` in little-endian.
    const MAGIC: u64 = u64::from_le_bytes(*b"PULZLOG\0");

    fn header(&self) -> &DumpHeader<Self::Present> {
        &self.header
    }
}
