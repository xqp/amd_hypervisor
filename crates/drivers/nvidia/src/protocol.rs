//! NVIDIA GSP-RM RPC transport and message structures.
//!
//! All parsing and patching in this module operates on plain byte slices with
//! no hardware dependencies, so it can be unit-tested natively on the host.

use spoof::Seed;

use crate::uuid;

/// Valid signature in `rpc_message_header_v::signature` (`"VRPC"` in
/// little-endian).
pub const RPC_SIGNATURE_VALID: u32 = 0x4350_5256;

/// `NV_VGPU_MSG_FUNCTION_GSP_RM_CONTROL` RPC function identifier.
pub const RPC_FUNC_GSP_RM_CONTROL: u32 = 73;

/// `NV2080_CTRL_CMD_GPU_GET_GID_INFO` control command identifier.
pub const CTRL_CMD_GPU_GET_GID_INFO: u32 = 0x2080_014a;

/// Mask for the format bits in `NV2080_CTRL_GPU_GET_GID_INFO_PARAMS::flags`.
pub const GID_FLAGS_FORMAT_MASK: u32 = 0x3;

/// `NV2080_GPU_CMD_GPU_GET_GID_FLAGS_FORMAT_BINARY`.
pub const GID_FLAGS_FORMAT_BINARY: u32 = 1;

/// Maximum length of the `data` array in `NV2080_CTRL_GPU_GET_GID_INFO_PARAMS`.
pub const GID_MAX_LENGTH: usize = 256;

/// Size of the `GSP_MSG_QUEUE_ELEMENT` header preceding `rpc_message_header_v`.
///
/// Layout: `authTagBuffer[16]` (0x00), `aadBuffer[16]` (0x10), `checkSum`
/// (0x20), `seqNum` (0x24), `elemCount` (0x28), `pad` (0x2c).
pub const MSG_ELEMENT_HEADER_LEN: usize = 48;

/// Offset of `checkSum` inside `GSP_MSG_QUEUE_ELEMENT`.
pub const MSG_ELEMENT_CHECKSUM_OFFSET: usize = 32;

/// Size of `rpc_message_header_v` in bytes.
///
/// Layout: `header_version` (0x00), `signature` (0x04), `length` (0x08),
/// `function` (0x0c), `rpc_result` (0x10), `rpc_result_private` (0x14),
/// `sequence` (0x18), `cpu_rm_gfid` (0x1c).
pub const RPC_HEADER_LEN: usize = 32;

/// Size of `rpc_gsp_rm_control_v03_00` fixed fields before `params[]`.
///
/// Layout: `hClient` (0x00), `hObject` (0x04), `cmd` (0x08), `status` (0x0c),
/// `paramsSize` (0x10), `flags` (0x14).
pub const RM_CONTROL_HEADER_LEN: usize = 24;

/// Size of the fixed fields in `NV2080_CTRL_GPU_GET_GID_INFO_PARAMS` before
/// `data[]` (`index`, `flags`, `length`).
pub const GID_PARAMS_HEADER_LEN: usize = 12;

/// Size of one `LibosMemoryRegionInitArgument` entry in `libos_init_args`.
pub const LIBOS_REGION_ARG_LEN: usize = 40;

/// Maximum number of `LibosMemoryRegionInitArgument` entries scanned.
pub const LIBOS_MAX_REGION_ARGS: usize = 16;

/// `LIBOS_MEMORY_REGION_LOC_SYSMEM` (system memory, i.e., guest RAM).
pub const LIBOS_LOC_SYSMEM: u8 = 1;

/// `LIBOS_MEMORY_REGION_INIT_ARGUMENT_ID_CMDQ` (`"CMDQ"` ASCII tag used by
/// `LibOS` to identify the command/message queue descriptor region).
pub const LIBOS_ID_CMDQ: u64 = u64::from_le_bytes(*b"CMDQ\0\0\0\0");

/// `LIBOS_MEMORY_REGION_INIT_ARGUMENT_ID_MSGQ` (`"MSGQ"` ASCII tag).
pub const LIBOS_ID_MSGQ: u64 = u64::from_le_bytes(*b"MSGQ\0\0\0\0");

/// Parsed `GSP_MSG_QUEUE_ELEMENT` header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MsgElementHeader {
    /// XOR checksum over the entire message element (with this field zeroed).
    pub checksum: u32,
    /// Monotonically increasing sequence number.
    pub seq_num: u32,
    /// Number of 4 KiB queue pages occupied by this message.
    pub elem_count: u32,
}

impl MsgElementHeader {
    /// Parses a `GSP_MSG_QUEUE_ELEMENT` header from the first 48 bytes of
    /// `buf`.
    #[must_use]
    pub fn parse(buf: &[u8]) -> Option<Self> {
        if buf.len() < MSG_ELEMENT_HEADER_LEN {
            return None;
        }
        Some(Self {
            checksum: read_u32_le(buf, 32)?,
            seq_num: read_u32_le(buf, 36)?,
            elem_count: read_u32_le(buf, 40)?,
        })
    }
}

/// Parsed `rpc_message_header_v`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RpcHeader {
    /// Header version word.
    pub header_version: u32,
    /// Must equal [`RPC_SIGNATURE_VALID`].
    pub signature: u32,
    /// Total RPC length in bytes, including this 32-byte header.
    pub length: u32,
    /// RPC function identifier (e.g. [`RPC_FUNC_GSP_RM_CONTROL`]).
    pub function: u32,
    /// Result status code written by the GSP.
    pub rpc_result: u32,
    /// Sequence number echoed by the GSP.
    pub sequence: u32,
}

impl RpcHeader {
    /// Parses `rpc_message_header_v` from `buf`.
    #[must_use]
    pub fn parse(buf: &[u8]) -> Option<Self> {
        if buf.len() < RPC_HEADER_LEN {
            return None;
        }
        let signature = read_u32_le(buf, 4)?;
        if signature != RPC_SIGNATURE_VALID {
            return None;
        }
        Some(Self {
            header_version: read_u32_le(buf, 0)?,
            signature,
            length: read_u32_le(buf, 8)?,
            function: read_u32_le(buf, 12)?,
            rpc_result: read_u32_le(buf, 16)?,
            sequence: read_u32_le(buf, 24)?,
        })
    }
}

/// Parsed `rpc_gsp_rm_control_v03_00` header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RmControlHeader {
    /// Client handle.
    pub h_client: u32,
    /// Target object handle.
    pub h_object: u32,
    /// RM control command (e.g. [`CTRL_CMD_GPU_GET_GID_INFO`]).
    pub cmd: u32,
    /// RM status code returned by the GSP.
    pub status: u32,
    /// Byte length of the parameter block immediately following this header.
    pub params_size: u32,
    /// Control flags.
    pub flags: u32,
}

impl RmControlHeader {
    /// Parses `rpc_gsp_rm_control_v03_00` from `buf`.
    #[must_use]
    pub fn parse(buf: &[u8]) -> Option<Self> {
        if buf.len() < RM_CONTROL_HEADER_LEN {
            return None;
        }
        Some(Self {
            h_client: read_u32_le(buf, 0)?,
            h_object: read_u32_le(buf, 4)?,
            cmd: read_u32_le(buf, 8)?,
            status: read_u32_le(buf, 12)?,
            params_size: read_u32_le(buf, 16)?,
            flags: read_u32_le(buf, 20)?,
        })
    }
}

/// Computes the NVIDIA GSP message queue XOR checksum over `element`.
///
/// The checksum is the XOR of every little-endian 32-bit word in `element`
/// with the `checkSum` field itself treated as zero. Trailing bytes that do
/// not fill a full 32-bit word are zero-padded on the high side.
#[must_use]
pub fn compute_checksum(element: &[u8]) -> u32 {
    let mut acc = 0u32;
    let mut offset = 0usize;
    while offset < element.len() {
        if offset == MSG_ELEMENT_CHECKSUM_OFFSET {
            offset += 4;
            continue;
        }
        let mut word = [0u8; 4];
        let avail = (element.len() - offset).min(4);
        word[..avail].copy_from_slice(&element[offset..offset + avail]);
        acc ^= u32::from_le_bytes(word);
        offset += 4;
    }
    acc
}

/// Checks whether a `cmdq` message element is a
/// `NV2080_CTRL_CMD_GPU_GET_GID_INFO` request, returning its `seq_num` if so.
#[must_use]
pub fn is_get_gid_info_request(element: &[u8]) -> Option<u32> {
    let elem = MsgElementHeader::parse(element)?;
    let rpc = RpcHeader::parse(element.get(MSG_ELEMENT_HEADER_LEN..)?)?;
    if rpc.function != RPC_FUNC_GSP_RM_CONTROL {
        return None;
    }
    let ctrl_offset = MSG_ELEMENT_HEADER_LEN + RPC_HEADER_LEN;
    let ctrl = RmControlHeader::parse(element.get(ctrl_offset..)?)?;
    if ctrl.cmd == CTRL_CMD_GPU_GET_GID_INFO {
        Some(elem.seq_num)
    } else {
        None
    }
}

/// Inspects a `msgq` response element; if it is a successful
/// `NV2080_CTRL_CMD_GPU_GET_GID_INFO` reply, spoofs the GPU UUID in place and
/// updates `GSP_MSG_QUEUE_ELEMENT::checkSum`.
///
/// Returns `true` if the element was modified.
pub fn spoof_get_gid_info_reply(element: &mut [u8], seed: &Seed) -> bool {
    let Some(rpc) = element
        .get(MSG_ELEMENT_HEADER_LEN..)
        .and_then(RpcHeader::parse)
    else {
        return false;
    };
    if rpc.function != RPC_FUNC_GSP_RM_CONTROL || rpc.rpc_result != 0 {
        return false;
    }
    let ctrl_offset = MSG_ELEMENT_HEADER_LEN + RPC_HEADER_LEN;
    let Some(ctrl) = element.get(ctrl_offset..).and_then(RmControlHeader::parse) else {
        return false;
    };
    if ctrl.cmd != CTRL_CMD_GPU_GET_GID_INFO || ctrl.status != 0 {
        return false;
    }

    let params_offset = ctrl_offset + RM_CONTROL_HEADER_LEN;
    let Some(params) = element.get_mut(params_offset..) else {
        return false;
    };
    if params.len() < GID_PARAMS_HEADER_LEN {
        return false;
    }
    let Some(flags) = read_u32_le(params, 4) else {
        return false;
    };
    let Some(length) = read_u32_le(params, 8) else {
        return false;
    };
    let length = usize::try_from(length).unwrap_or(0);
    if length == 0 || length > GID_MAX_LENGTH {
        return false;
    }
    let Some(data) = params.get_mut(GID_PARAMS_HEADER_LEN..GID_PARAMS_HEADER_LEN + length) else {
        return false;
    };

    let is_binary = (flags & GID_FLAGS_FORMAT_MASK) == GID_FLAGS_FORMAT_BINARY;
    if !uuid::spoof_gid_data(data, is_binary, seed) {
        return false;
    }

    // Recompute the transport checksum over the full message length.
    let total_len =
        (MSG_ELEMENT_HEADER_LEN + usize::try_from(rpc.length).unwrap_or(0)).min(element.len());
    let checksum = compute_checksum(&element[..total_len]);
    element[MSG_ELEMENT_CHECKSUM_OFFSET..MSG_ELEMENT_CHECKSUM_OFFSET + 4]
        .copy_from_slice(&checksum.to_le_bytes());
    true
}

/// Scans `haystack` for the 16-byte GPU GID `needle` in both its natural and
/// byte-reversed orders, replacing every occurrence in place with a
/// deterministic spoof derived from `seed`. Returns how many were replaced.
///
/// On CPU-RM (consumer Ada under Windows) the PMU writes the computed GID into
/// its FBQ buffer as a raw 16-byte array, but whether it is stored most- or
/// least-significant-byte first is not yet known, so both orders are matched.
/// A natural-order hit is replaced with the spoof of `needle`; a reversed hit
/// with the byte-reverse of that same spoof, so the logical UUID the guest
/// ultimately reads is identical whichever order the PMU used.
///
/// This is the DMA-buffer counterpart of [`spoof_get_gid_info_reply`]: the GSP
/// path knows the reply's structure and patches a typed field, whereas here
/// the FBQ element layout is still unknown, so a known-value search locates the
/// GID until the layout is reverse-engineered.
#[must_use]
pub fn find_and_spoof_gid(
    haystack: &mut [u8],
    needle: &[u8; uuid::UUID_BYTES],
    seed: &Seed,
) -> usize {
    if haystack.len() < uuid::UUID_BYTES {
        return 0;
    }

    let spoofed = uuid::spoof_binary_uuid(needle, seed);

    let mut reversed_needle = *needle;
    reversed_needle.reverse();
    let mut reversed_spoof = spoofed;
    reversed_spoof.reverse();

    let mut replacements = 0;
    let mut index = 0;
    // The last window of `UUID_BYTES` bytes starts here.
    let last = haystack.len() - uuid::UUID_BYTES;
    while index <= last {
        let window = &mut haystack[index..index + uuid::UUID_BYTES];
        if window == needle {
            window.copy_from_slice(&spoofed);
        } else if window == reversed_needle {
            window.copy_from_slice(&reversed_spoof);
        } else {
            index += 1;
            continue;
        }
        replacements += 1;
        // Skip the bytes just written so a replacement is never rematched.
        index += uuid::UUID_BYTES;
    }
    replacements
}

/// Queue physical addresses extracted from a `libos_init_args` table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QueueLocations {
    /// Guest physical address of the `cmdq` region (header + ring pages).
    pub cmdq_phys: u64,
    /// Size of the `cmdq` region in bytes.
    pub cmdq_size: u64,
    /// Guest physical address of the `msgq` region (header + ring pages).
    pub msgq_phys: u64,
    /// Size of the `msgq` region in bytes.
    pub msgq_size: u64,
}

/// Parses an array of `LibosMemoryRegionInitArgument` entries to find the
/// `CMDQ` and `MSGQ` regions in system memory.
///
/// Each 40-byte entry has the layout:
/// - `id8: u64` (offset 0)
/// - `pa: u64` (offset 8)
/// - `size: u64` (offset 16)
/// - `kind: u8` (offset 24)
/// - `loc: u8` (offset 25)
#[must_use]
pub fn parse_libos_init_args(buf: &[u8]) -> Option<QueueLocations> {
    let mut cmdq = None;
    let mut msgq = None;

    let count = (buf.len() / LIBOS_REGION_ARG_LEN).min(LIBOS_MAX_REGION_ARGS);
    for i in 0..count {
        let base = i * LIBOS_REGION_ARG_LEN;
        let id8 = read_u64_le(buf, base)?;
        if id8 == 0 {
            break;
        }
        let pa = read_u64_le(buf, base + 8)?;
        let size = read_u64_le(buf, base + 16)?;
        let loc = buf[base + 25];
        if loc != LIBOS_LOC_SYSMEM || pa == 0 || size == 0 {
            continue;
        }
        if id8 == LIBOS_ID_CMDQ {
            cmdq = Some((pa, size));
        } else if id8 == LIBOS_ID_MSGQ {
            msgq = Some((pa, size));
        }
    }

    let (cmdq_phys, cmdq_size) = cmdq?;
    let (msgq_phys, msgq_size) = msgq?;
    Some(QueueLocations {
        cmdq_phys,
        cmdq_size,
        msgq_phys,
        msgq_size,
    })
}

/// Reads a little-endian `u32` at `offset` in `buf`.
fn read_u32_le(buf: &[u8], offset: usize) -> Option<u32> {
    let slice = buf.get(offset..offset + 4)?;
    let bytes: [u8; 4] = slice.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

/// Reads a little-endian `u64` at `offset` in `buf`.
fn read_u64_le(buf: &[u8], offset: usize) -> Option<u64> {
    let slice = buf.get(offset..offset + 8)?;
    let bytes: [u8; 8] = slice.try_into().ok()?;
    Some(u64::from_le_bytes(bytes))
}

#[cfg(test)]
mod tests {
    use alloc::{vec, vec::Vec};

    use super::*;

    const TEST_SEED: Seed = Seed::new(*b"pulzar-rpc-seed!");

    fn build_get_gid_element(
        seq_num: u32,
        rpc_result: u32,
        ctrl_status: u32,
        flags: u32,
        gid_data: &[u8],
    ) -> Vec<u8> {
        let params_size = GID_PARAMS_HEADER_LEN + GID_MAX_LENGTH;
        let rpc_len = RPC_HEADER_LEN + RM_CONTROL_HEADER_LEN + params_size;
        let total = MSG_ELEMENT_HEADER_LEN + rpc_len;
        let mut buf = vec![0u8; total];

        // GSP_MSG_QUEUE_ELEMENT header
        buf[36..40].copy_from_slice(&seq_num.to_le_bytes());
        buf[40..44].copy_from_slice(&1u32.to_le_bytes());

        // rpc_message_header_v
        let rpc = MSG_ELEMENT_HEADER_LEN;
        buf[rpc..rpc + 4].copy_from_slice(&0x0003_0000u32.to_le_bytes());
        buf[rpc + 4..rpc + 8].copy_from_slice(&RPC_SIGNATURE_VALID.to_le_bytes());
        #[expect(
            clippy::cast_possible_truncation,
            reason = "test RPC length is < 512 bytes"
        )]
        buf[rpc + 8..rpc + 12].copy_from_slice(&(rpc_len as u32).to_le_bytes());
        buf[rpc + 12..rpc + 16].copy_from_slice(&RPC_FUNC_GSP_RM_CONTROL.to_le_bytes());
        buf[rpc + 16..rpc + 20].copy_from_slice(&rpc_result.to_le_bytes());
        buf[rpc + 24..rpc + 28].copy_from_slice(&seq_num.to_le_bytes());

        // rpc_gsp_rm_control_v03_00
        let ctrl = rpc + RPC_HEADER_LEN;
        buf[ctrl + 8..ctrl + 12].copy_from_slice(&CTRL_CMD_GPU_GET_GID_INFO.to_le_bytes());
        buf[ctrl + 12..ctrl + 16].copy_from_slice(&ctrl_status.to_le_bytes());
        #[expect(
            clippy::cast_possible_truncation,
            reason = "test params_size is 268 bytes"
        )]
        buf[ctrl + 16..ctrl + 20].copy_from_slice(&(params_size as u32).to_le_bytes());

        // NV2080_CTRL_GPU_GET_GID_INFO_PARAMS
        let params = ctrl + RM_CONTROL_HEADER_LEN;
        buf[params + 4..params + 8].copy_from_slice(&flags.to_le_bytes());
        #[expect(
            clippy::cast_possible_truncation,
            reason = "test gid_data length is <= 256 bytes"
        )]
        buf[params + 8..params + 12].copy_from_slice(&(gid_data.len() as u32).to_le_bytes());
        buf[params + GID_PARAMS_HEADER_LEN..params + GID_PARAMS_HEADER_LEN + gid_data.len()]
            .copy_from_slice(gid_data);

        let checksum = compute_checksum(&buf);
        buf[MSG_ELEMENT_CHECKSUM_OFFSET..MSG_ELEMENT_CHECKSUM_OFFSET + 4]
            .copy_from_slice(&checksum.to_le_bytes());
        buf
    }

    #[test]
    fn detects_get_gid_info_request() {
        let elem = build_get_gid_element(42, 0, 0, GID_FLAGS_FORMAT_BINARY, &[0u8; 16]);
        assert_eq!(is_get_gid_info_request(&elem), Some(42));
    }

    #[test]
    fn spoofs_binary_reply_and_updates_checksum() {
        let orig = [0x42u8; uuid::UUID_BYTES];
        let mut elem = build_get_gid_element(7, 0, 0, GID_FLAGS_FORMAT_BINARY, &orig);

        assert!(spoof_get_gid_info_reply(&mut elem, &TEST_SEED));

        let data_off =
            MSG_ELEMENT_HEADER_LEN + RPC_HEADER_LEN + RM_CONTROL_HEADER_LEN + GID_PARAMS_HEADER_LEN;
        let patched = &elem[data_off..data_off + uuid::UUID_BYTES];
        assert_ne!(patched, &orig);
        assert_eq!(patched, &uuid::spoof_binary_uuid(&orig, &TEST_SEED));

        let stored_checksum = MsgElementHeader::parse(&elem).unwrap().checksum;
        assert_eq!(stored_checksum, compute_checksum(&elem));
    }

    #[test]
    fn spoofs_ascii_reply_matching_binary() {
        let orig = [0x99u8; uuid::UUID_BYTES];
        let ascii = uuid::format_ascii_gpu_uuid(&orig);
        let mut elem = build_get_gid_element(9, 0, 0, 0, &ascii);

        assert!(spoof_get_gid_info_reply(&mut elem, &TEST_SEED));

        let data_off =
            MSG_ELEMENT_HEADER_LEN + RPC_HEADER_LEN + RM_CONTROL_HEADER_LEN + GID_PARAMS_HEADER_LEN;
        let patched = &elem[data_off..data_off + uuid::ASCII_GPU_UUID_LEN];
        let expected = uuid::format_ascii_gpu_uuid(&uuid::spoof_binary_uuid(&orig, &TEST_SEED));
        assert_eq!(patched, &expected);
    }

    #[test]
    fn ignores_failed_rpc_reply() {
        let orig = [0x11u8; uuid::UUID_BYTES];
        let mut elem = build_get_gid_element(10, 0, 1, GID_FLAGS_FORMAT_BINARY, &orig);
        assert!(!spoof_get_gid_info_reply(&mut elem, &TEST_SEED));
    }

    #[test]
    fn parses_libos_init_args() {
        let mut buf = vec![0u8; 3 * LIBOS_REGION_ARG_LEN];
        // Entry 0: CMDQ in SYSMEM
        buf[0..8].copy_from_slice(&LIBOS_ID_CMDQ.to_le_bytes());
        buf[8..16].copy_from_slice(&0x1_0000_0000u64.to_le_bytes());
        buf[16..24].copy_from_slice(&0x2_0000u64.to_le_bytes());
        buf[25] = LIBOS_LOC_SYSMEM;
        // Entry 1: MSGQ in SYSMEM
        let e1 = LIBOS_REGION_ARG_LEN;
        buf[e1..e1 + 8].copy_from_slice(&LIBOS_ID_MSGQ.to_le_bytes());
        buf[e1 + 8..e1 + 16].copy_from_slice(&0x1_0002_0000u64.to_le_bytes());
        buf[e1 + 16..e1 + 24].copy_from_slice(&0x2_0000u64.to_le_bytes());
        buf[e1 + 25] = LIBOS_LOC_SYSMEM;

        let loc = parse_libos_init_args(&buf).expect("should parse CMDQ and MSGQ");
        assert_eq!(loc.cmdq_phys, 0x1_0000_0000);
        assert_eq!(loc.cmdq_size, 0x2_0000);
        assert_eq!(loc.msgq_phys, 0x1_0002_0000);
        assert_eq!(loc.msgq_size, 0x2_0000);
    }

    const GID_NEEDLE: [u8; uuid::UUID_BYTES] = [
        0xc9, 0x65, 0xb1, 0x53, 0x10, 0x04, 0x95, 0x2c, 0x86, 0xab, 0xa7, 0x03, 0xe8, 0x89, 0x20,
        0xde,
    ];

    #[test]
    fn find_and_spoof_gid_replaces_natural_order() {
        let mut buf = vec![0xa5u8; 64];
        buf[20..36].copy_from_slice(&GID_NEEDLE);

        assert_eq!(find_and_spoof_gid(&mut buf, &GID_NEEDLE, &TEST_SEED), 1);

        let expected = uuid::spoof_binary_uuid(&GID_NEEDLE, &TEST_SEED);
        assert_eq!(&buf[20..36], &expected);
        assert!(buf[..20].iter().all(|&b| b == 0xa5));
        assert!(buf[36..].iter().all(|&b| b == 0xa5));
    }

    #[test]
    fn find_and_spoof_gid_replaces_reversed_order() {
        let mut reversed = GID_NEEDLE;
        reversed.reverse();
        let mut buf = vec![0u8; 48];
        buf[8..24].copy_from_slice(&reversed);

        assert_eq!(find_and_spoof_gid(&mut buf, &GID_NEEDLE, &TEST_SEED), 1);

        // A reversed hit must decode to the same logical spoof as a natural hit.
        let mut patched = [0u8; uuid::UUID_BYTES];
        patched.copy_from_slice(&buf[8..24]);
        patched.reverse();
        assert_eq!(patched, uuid::spoof_binary_uuid(&GID_NEEDLE, &TEST_SEED));
    }

    #[test]
    fn find_and_spoof_gid_handles_multiple_occurrences() {
        let mut buf = vec![0u8; 3 * uuid::UUID_BYTES];
        buf[0..16].copy_from_slice(&GID_NEEDLE);
        buf[32..48].copy_from_slice(&GID_NEEDLE);

        assert_eq!(find_and_spoof_gid(&mut buf, &GID_NEEDLE, &TEST_SEED), 2);

        let expected = uuid::spoof_binary_uuid(&GID_NEEDLE, &TEST_SEED);
        assert_eq!(&buf[0..16], &expected);
        assert_eq!(&buf[32..48], &expected);
    }

    #[test]
    fn find_and_spoof_gid_ignores_absent_and_short_buffers() {
        let mut absent = vec![0x11u8; 64];
        assert_eq!(find_and_spoof_gid(&mut absent, &GID_NEEDLE, &TEST_SEED), 0);
        assert!(absent.iter().all(|&b| b == 0x11));

        let mut short = GID_NEEDLE[..8].to_vec();
        assert_eq!(find_and_spoof_gid(&mut short, &GID_NEEDLE, &TEST_SEED), 0);
    }
}
