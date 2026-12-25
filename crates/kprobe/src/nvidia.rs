//! NVIDIA `D3DKMTEscape` UUID spoofing over kernel-function interception.
//!
//! `nvapi64.dll`, `nvml.dll`, `nvidia-smi`, CUDA, and Vulkan query NVIDIA GPU
//! UUIDs through `D3DKMTEscape` (`Type == D3DKMT_ESCAPE_DRIVERPRIVATE`), which
//! wraps either an `NVOS54_PARAMETERS` control block with command
//! `NV2080_CTRL_CMD_GPU_GET_GID_INFO` (`0x2080_014A`) or an inline ASCII
//! `GPU-xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx` response.
//!
//! Both binary (16-byte) and ASCII (40-byte `GPU-...`) responses are mapped
//! through the same [`spoof::uuid`] transform over the canonical 16-byte UUID,
//! so every API sees the exact same spoofed UUID for a given GPU and seed.

use spoof::Seed;

use crate::GuestMemory;

/// `D3DKMT_ESCAPE` byte offsets under the stable Microsoft WDK x64 ABI.
const ESCAPE_TYPE_OFFSET: usize = 0x08;
const ESCAPE_PRIVATE_PTR_OFFSET: usize = 0x10;
const ESCAPE_PRIVATE_SIZE_OFFSET: usize = 0x18;
const ESCAPE_HEADER_BYTES: usize = 0x20;

/// `D3DKMT_ESCAPE_DRIVERPRIVATE`.
const ESCAPE_TYPE_DRIVERPRIVATE: u32 = 0;

/// Maximum private escape buffer we inspect on entry/return.
const MAX_ESCAPE_BYTES: u32 = 4096;

/// Bytes inspected at the front of `pPrivateDriverData` to locate an embedded
/// `NVOS54_PARAMETERS` control block.
const HEADER_SCAN_BYTES: usize = 128;

/// `NV2080_CTRL_CMD_GPU_GET_GID_INFO` from NVIDIA's control interface.
pub const NV2080_CTRL_CMD_GPU_GET_GID_INFO: u32 = 0x2080_014A;

/// Minimum byte size of `NV2080_CTRL_GPU_GET_GID_INFO_PARAMS` header + 16-byte
/// binary UUID (`index: u32, flags: u32, length: u32, data[16..=256]`).
const GID_PARAMS_MIN_BYTES: u32 = 12 + 16;

/// Full byte size of `NV2080_CTRL_GPU_GET_GID_INFO_PARAMS` (`12 + 256`).
const GID_PARAMS_MAX_BYTES: u32 = 12 + 256;

/// ASCII `GPU-xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx` byte length (without NUL).
pub const ASCII_GPU_UUID_LEN: usize = 40;

/// What a matched `D3DKMTEscape` entry wants rewritten when the call returns.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReturnTarget {
    /// Indirect `NV2080_CTRL_GPU_GET_GID_INFO_PARAMS` buffer pointed to by an
    /// `NVOS54_PARAMETERS` block inside `pPrivateDriverData`.
    GidParams {
        /// Guest virtual address of `NV2080_CTRL_GPU_GET_GID_INFO_PARAMS`.
        params_va: u64,
        /// Byte size declared in `NVOS54_PARAMETERS.paramsSize`.
        params_size: u32,
    },
    /// Inline scan of `pPrivateDriverData` for `GPU-...` ASCII UUIDs.
    InlineBuffer {
        /// Guest virtual address of `pPrivateDriverData`.
        buffer_va: u64,
        /// Byte length of `pPrivateDriverData` (clamped to `MAX_ESCAPE_BYTES`).
        buffer_size: u32,
    },
}

/// Inspects a `D3DKMT_ESCAPE*` passed in `escape_va` (`RCX` at entry).
///
/// Returns `Some(ReturnTarget)` only when the escape looks like an NVIDIA
/// driver-private GPU UUID query, so rendering and unrelated escapes skip the
/// return breakpoint completely.
pub fn inspect_entry<M: GuestMemory>(escape_va: u64, mem: &M) -> Option<ReturnTarget> {
    if !is_canonical_nonzero(escape_va) {
        return None;
    }
    let mut header = [0_u8; ESCAPE_HEADER_BYTES];
    if !mem.read(escape_va, &mut header) {
        return None;
    }
    let escape_type = read_u32(&header, ESCAPE_TYPE_OFFSET);
    if escape_type != ESCAPE_TYPE_DRIVERPRIVATE {
        return None;
    }
    let private_ptr = read_u64(&header, ESCAPE_PRIVATE_PTR_OFFSET);
    let private_size = read_u32(&header, ESCAPE_PRIVATE_SIZE_OFFSET);
    if !is_canonical_nonzero(private_ptr) || !(16..=MAX_ESCAPE_BYTES).contains(&private_size) {
        return None;
    }

    let scan_len = usize::try_from(private_size)
        .unwrap_or(HEADER_SCAN_BYTES)
        .min(HEADER_SCAN_BYTES);
    let mut probe = [0_u8; HEADER_SCAN_BYTES];
    if !mem.read(private_ptr, &mut probe[..scan_len]) {
        return None;
    }

    // Look for NVOS54_PARAMETERS { hClient(+0), hObject(+4), cmd(+8), flags(+12),
    // params(+16), paramsSize(+24), status(+28) } where cmd == GET_GID_INFO.
    if let Some((params_va, params_size)) = find_nvos54_gid_params(&probe[..scan_len]) {
        return Some(ReturnTarget::GidParams {
            params_va,
            params_size,
        });
    }

    // Fallback: small driver-private buffer that contains the NVIDIA escape
    // signature ("NVDA") or command ID inline.
    if contains_u32(&probe[..scan_len], NV2080_CTRL_CMD_GPU_GET_GID_INFO)
        || contains_u32(&probe[..scan_len], u32::from_le_bytes(*b"NVDA"))
    {
        return Some(ReturnTarget::InlineBuffer {
            buffer_va: private_ptr,
            buffer_size: private_size,
        });
    }

    None
}

/// Outcome of attempting to rewrite a matched `D3DKMTEscape` output buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RewriteOutcome {
    /// A GPU UUID was found and replaced in place.
    Rewritten,
    /// The buffer was readable but contained no GPU UUID to replace.
    Unchanged,
    /// Reading or writing guest linear memory failed.
    MemoryError,
}

/// Rewrites the GPU UUID in the guest buffer described by `target` after a
/// successful `D3DKMTEscape` return (`RAX == 0`).
pub fn rewrite_return<M: GuestMemory>(
    target: ReturnTarget,
    mem: &mut M,
    seed: &Seed,
) -> RewriteOutcome {
    match target {
        ReturnTarget::GidParams {
            params_va,
            params_size,
        } => {
            let Ok(len) = usize::try_from(params_size.min(GID_PARAMS_MAX_BYTES)) else {
                return RewriteOutcome::MemoryError;
            };
            let mut buf = [0_u8; GID_PARAMS_MAX_BYTES as usize];
            if !mem.read(params_va, &mut buf[..len]) {
                return RewriteOutcome::MemoryError;
            }
            if !rewrite_gid_params(&mut buf[..len], seed) {
                return RewriteOutcome::Unchanged;
            }
            if !mem.write(params_va, &buf[..len]) {
                return RewriteOutcome::MemoryError;
            }
            RewriteOutcome::Rewritten
        }
        ReturnTarget::InlineBuffer {
            buffer_va,
            buffer_size,
        } => {
            let Ok(len) = usize::try_from(buffer_size.min(MAX_ESCAPE_BYTES)) else {
                return RewriteOutcome::MemoryError;
            };
            let mut buf = [0_u8; MAX_ESCAPE_BYTES as usize];
            if !mem.read(buffer_va, &mut buf[..len]) {
                return RewriteOutcome::MemoryError;
            }
            if !rewrite_inline_ascii_uuids(&mut buf[..len], seed) {
                return RewriteOutcome::Unchanged;
            }
            if !mem.write(buffer_va, &buf[..len]) {
                return RewriteOutcome::MemoryError;
            }
            RewriteOutcome::Rewritten
        }
    }
}

/// Rewrites an in-memory `NV2080_CTRL_GPU_GET_GID_INFO_PARAMS` payload in
/// place.
///
/// Supports both binary 16-byte SHA-1 UUIDs (`length == 16`) and ASCII
/// `GPU-xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx` UUIDs (`length == 40 || 41`),
/// deriving both from the same [`spoof::uuid`] output so they always agree.
pub fn rewrite_gid_params(buf: &mut [u8], seed: &Seed) -> bool {
    if buf.len() < GID_PARAMS_MIN_BYTES as usize {
        return false;
    }
    let length = read_u32(buf, 8);
    let data = &mut buf[12..];

    // Binary 16-byte UUID (SHA-1 format).
    if length == 16 && data.len() >= 16 {
        let mut original = [0_u8; 16];
        original.copy_from_slice(&data[..16]);
        if original == [0; 16] {
            return false;
        }
        let replaced = spoof::uuid(&original, seed);
        data[..16].copy_from_slice(&replaced);
        return true;
    }

    // ASCII "GPU-xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx" (with or without NUL).
    if (length == 40 || length == 41) && data.len() >= ASCII_GPU_UUID_LEN {
        return rewrite_ascii_gpu_uuid(&mut data[..ASCII_GPU_UUID_LEN], seed);
    }

    false
}

/// Scans `buf` for any `GPU-xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx` ASCII UUID
/// and rewrites every occurrence in place using [`spoof::uuid`].
pub fn rewrite_inline_ascii_uuids(buf: &mut [u8], seed: &Seed) -> bool {
    if buf.len() < ASCII_GPU_UUID_LEN {
        return false;
    }
    let mut changed = false;
    let mut index = 0;
    while index + ASCII_GPU_UUID_LEN <= buf.len() {
        if &buf[index..index + 4] == b"GPU-"
            && rewrite_ascii_gpu_uuid(&mut buf[index..index + ASCII_GPU_UUID_LEN], seed)
        {
            changed = true;
            index += ASCII_GPU_UUID_LEN;
        } else {
            index += 1;
        }
    }
    changed
}

/// Parses and replaces one 40-byte `GPU-xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`
/// slice in place.
fn rewrite_ascii_gpu_uuid(slice: &mut [u8], seed: &Seed) -> bool {
    let Some(original) = parse_ascii_gpu_uuid(slice) else {
        return false;
    };
    let replaced = spoof::uuid(&original, seed);
    format_ascii_gpu_uuid(&replaced, slice);
    true
}

/// Parses `GPU-xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx` into 16 canonical bytes.
#[must_use]
pub fn parse_ascii_gpu_uuid(slice: &[u8]) -> Option<[u8; 16]> {
    if slice.len() < ASCII_GPU_UUID_LEN || &slice[..4] != b"GPU-" {
        return None;
    }
    let hex = &slice[4..ASCII_GPU_UUID_LEN];
    if hex[8] != b'-' || hex[13] != b'-' || hex[18] != b'-' || hex[23] != b'-' {
        return None;
    }
    let mut out = [0_u8; 16];
    let mut pos = 0;
    for byte in &mut out {
        if matches!(pos, 8 | 13 | 18 | 23) {
            pos += 1;
        }
        let hi = hex_nibble(hex[pos])?;
        let lo = hex_nibble(hex[pos + 1])?;
        *byte = (hi << 4) | lo;
        pos += 2;
    }
    Some(out)
}

/// Formats 16 canonical UUID bytes into 40-byte lowercase
/// `GPU-xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`.
pub fn format_ascii_gpu_uuid(uuid: &[u8; 16], out: &mut [u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    debug_assert!(out.len() >= ASCII_GPU_UUID_LEN);
    out[..4].copy_from_slice(b"GPU-");
    let mut pos = 4;
    for (index, &byte) in uuid.iter().enumerate() {
        if matches!(index, 4 | 6 | 8 | 10) {
            out[pos] = b'-';
            pos += 1;
        }
        out[pos] = HEX[usize::from(byte >> 4)];
        out[pos + 1] = HEX[usize::from(byte & 0x0f)];
        pos += 2;
    }
}

fn find_nvos54_gid_params(probe: &[u8]) -> Option<(u64, u32)> {
    // NVOS54_PARAMETERS: cmd at +8, params (u64) at +16, paramsSize (u32) at +24.
    // Need at least 20 bytes from the cmd word: cmd(4) + flags(4) + params(8) +
    // paramsSize(4).
    let mut off = 0;
    while off + 20 <= probe.len() {
        if read_u32(probe, off) == NV2080_CTRL_CMD_GPU_GET_GID_INFO {
            let params_va = read_u64(probe, off + 8);
            let params_size = read_u32(probe, off + 16);
            if is_canonical_nonzero(params_va)
                && (GID_PARAMS_MIN_BYTES..=GID_PARAMS_MAX_BYTES).contains(&params_size)
            {
                return Some((params_va, params_size));
            }
        }
        off += 4;
    }
    None
}

fn contains_u32(haystack: &[u8], needle: u32) -> bool {
    let mut off = 0;
    while off + 4 <= haystack.len() {
        if read_u32(haystack, off) == needle {
            return true;
        }
        off += 4;
    }
    false
}

const fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

const fn is_canonical_nonzero(addr: u64) -> bool {
    if addr == 0 {
        return false;
    }
    let top = addr >> 47;
    top == 0 || top == 0x1_FFFF
}

fn read_u32(buf: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        buf[offset],
        buf[offset + 1],
        buf[offset + 2],
        buf[offset + 3],
    ])
}

fn read_u64(buf: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes([
        buf[offset],
        buf[offset + 1],
        buf[offset + 2],
        buf[offset + 3],
        buf[offset + 4],
        buf[offset + 5],
        buf[offset + 6],
        buf[offset + 7],
    ])
}
