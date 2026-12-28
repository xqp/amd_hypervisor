//! Deterministic, format-preserving GPU UUID spoofing.
//!
//! NVIDIA's `NV2080_CTRL_CMD_GPU_GET_GID_INFO` returns a GPU's UUID either as
//! raw binary bytes (16 bytes for SHA-1 / standard UUID, or 32 bytes for
//! SHA-256) or as an ASCII string (`GPU-xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`
//! for 16-byte UUIDs). Both representations must agree for the same physical
//! GPU so that NVML, CUDA, Vulkan and kernel drivers all observe the same
//! spoofed identity.

use spoof::Seed;

/// Standard binary GPU UUID length in bytes (128-bit UUID).
pub const UUID_BYTES: usize = 16;

/// Extended binary GPU GID length in bytes (SHA-256).
pub const GID_SHA256_BYTES: usize = 32;

/// Length of an ASCII `GPU-xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx` string
/// excluding any trailing NUL byte.
pub const ASCII_GPU_UUID_LEN: usize = 40;

/// Prefix of an ASCII GPU UUID string.
const GPU_PREFIX: &[u8; 4] = b"GPU-";

/// Lowercase hexadecimal digits for formatting ASCII UUIDs.
const HEX: &[u8; 16] = b"0123456789abcdef";

/// Replaces a 16-byte binary GPU UUID with a deterministic replacement derived
/// from `seed`.
///
/// The replacement preserves RFC 4122 version/variant bits if desired? No —
/// NVIDIA GPU UUIDs are SHA-1 digests truncated to 16 bytes, so any 16-byte
/// output from [`spoof::bytes`] is valid.
#[must_use]
pub fn spoof_binary_uuid(original: &[u8; UUID_BYTES], seed: &Seed) -> [u8; UUID_BYTES] {
    spoof::bytes(original, seed)
}

/// Replaces a 32-byte binary GPU GID (SHA-256) with a deterministic
/// replacement derived from `seed`.
#[must_use]
pub fn spoof_sha256_gid(original: &[u8; GID_SHA256_BYTES], seed: &Seed) -> [u8; GID_SHA256_BYTES] {
    spoof::bytes(original, seed)
}

/// Parses an ASCII `GPU-xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx` string into its
/// 16 raw bytes.
///
/// Returns `None` if `text` does not start with `GPU-` or is not a valid
/// hyphenated 16-byte hexadecimal UUID.
#[must_use]
pub fn parse_ascii_gpu_uuid(text: &[u8]) -> Option<[u8; UUID_BYTES]> {
    if text.len() < ASCII_GPU_UUID_LEN || &text[..4] != GPU_PREFIX {
        return None;
    }
    // Layout after "GPU-": 8-4-4-4-12 hex chars separated by '-'.
    let body = &text[4..ASCII_GPU_UUID_LEN];
    if body[8] != b'-' || body[13] != b'-' || body[18] != b'-' || body[23] != b'-' {
        return None;
    }
    let mut out = [0u8; UUID_BYTES];
    let mut src = 0usize;
    for byte in &mut out {
        if matches!(src, 8 | 13 | 18 | 23) {
            src += 1;
        }
        let hi = hex_nibble(body[src])?;
        let lo = hex_nibble(body[src + 1])?;
        *byte = (hi << 4) | lo;
        src += 2;
    }
    Some(out)
}

/// Formats 16 raw UUID bytes as `GPU-xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`.
#[must_use]
pub fn format_ascii_gpu_uuid(bytes: &[u8; UUID_BYTES]) -> [u8; ASCII_GPU_UUID_LEN] {
    let mut out = [0u8; ASCII_GPU_UUID_LEN];
    out[..4].copy_from_slice(GPU_PREFIX);
    let mut dst = 4usize;
    for (idx, &byte) in bytes.iter().enumerate() {
        if matches!(idx, 4 | 6 | 8 | 10) {
            out[dst] = b'-';
            dst += 1;
        }
        out[dst] = HEX[usize::from(byte >> 4)];
        out[dst + 1] = HEX[usize::from(byte & 0x0f)];
        dst += 2;
    }
    out
}

/// Spoofs a `NV2080_CTRL_GPU_GET_GID_INFO_PARAMS` payload `data[..length]` in
/// place, keeping binary and ASCII representations of the same GPU identical.
///
/// Returns `true` if `data` was recognized and replaced.
pub fn spoof_gid_data(data: &mut [u8], is_binary: bool, seed: &Seed) -> bool {
    if is_binary {
        if data.len() == UUID_BYTES {
            let mut orig = [0u8; UUID_BYTES];
            orig.copy_from_slice(data);
            data.copy_from_slice(&spoof_binary_uuid(&orig, seed));
            return true;
        }
        if data.len() == GID_SHA256_BYTES {
            let mut orig = [0u8; GID_SHA256_BYTES];
            orig.copy_from_slice(data);
            data.copy_from_slice(&spoof_sha256_gid(&orig, seed));
            return true;
        }
        return false;
    }

    // ASCII format: parse the 16-byte UUID, run the exact same binary
    // transform, and format back so binary and ASCII queries always agree.
    if let Some(orig) = parse_ascii_gpu_uuid(data) {
        let fake = spoof_binary_uuid(&orig, seed);
        let formatted = format_ascii_gpu_uuid(&fake);
        data[..ASCII_GPU_UUID_LEN].copy_from_slice(&formatted);
        return true;
    }
    false
}

/// Decodes one ASCII hexadecimal digit.
const fn hex_nibble(ch: u8) -> Option<u8> {
    match ch {
        b'0'..=b'9' => Some(ch - b'0'),
        b'a'..=b'f' => Some(ch - b'a' + 10),
        b'A'..=b'F' => Some(ch - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_SEED: Seed = Seed::new(*b"pulzar-gpu-seed!");
    const SAMPLE_UUID: [u8; UUID_BYTES] = [
        0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88,
    ];

    #[test]
    fn ascii_roundtrip() {
        let formatted = format_ascii_gpu_uuid(&SAMPLE_UUID);
        assert_eq!(&formatted, b"GPU-12345678-9abc-def0-1122-334455667788");
        assert_eq!(parse_ascii_gpu_uuid(&formatted), Some(SAMPLE_UUID));
    }

    #[test]
    fn binary_and_ascii_spoof_agree() {
        let mut bin = SAMPLE_UUID;
        assert!(spoof_gid_data(&mut bin, true, &TEST_SEED));
        assert_ne!(bin, SAMPLE_UUID);

        let mut ascii = format_ascii_gpu_uuid(&SAMPLE_UUID);
        assert!(spoof_gid_data(&mut ascii, false, &TEST_SEED));
        assert_eq!(parse_ascii_gpu_uuid(&ascii), Some(bin));
    }

    #[test]
    fn sha256_gid_spoofs_deterministically() {
        let orig = [0xab; GID_SHA256_BYTES];
        let mut a = orig;
        let mut b = orig;
        assert!(spoof_gid_data(&mut a, true, &TEST_SEED));
        assert!(spoof_gid_data(&mut b, true, &TEST_SEED));
        assert_eq!(a, b);
        assert_ne!(a, orig);
    }

    #[test]
    fn invalid_ascii_is_rejected() {
        let mut bad = *b"NOT-12345678-9abc-def0-1122-334455667788";
        assert!(!spoof_gid_data(&mut bad, false, &TEST_SEED));
    }
}
