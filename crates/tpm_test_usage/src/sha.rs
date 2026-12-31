//! SHA-256 and SHA-1 through the Windows CNG (BCrypt) API.
//!
//! This is the port of the reference's SECTION 6 one-shot hash wrappers
//! (`bcrypt_sha256_block` / `bcrypt_sha1_block`), which Vanguard calls for
//! every EK chunk, PCR bank read and canary-cell rotation. The reference
//! collapses the full
//! `BCryptOpenAlgorithmProvider` / `BCryptCreateHash` / `BCryptHashData` /
//! `BCryptFinishHash` / `BCryptDestroyHash` / `BCryptCloseAlgorithmProvider`
//! sequence into a single call; this port issues the same calls against
//! `bcrypt.dll` in the same order and propagates the same NTSTATUS values,
//! so the failure paths (provider open, hash create, data, finish) match one
//! for one.
//!
//! The reference first checks installable function hooks
//! (`g_vgk_bcrypt_sha256_fn` / `g_vgk_bcrypt_sha1_fn`) and only falls back to
//! the raw BCrypt path when no hook is wired. The hooks are initialized to
//! null and no shipped call site ever populates them, so this port goes
//! straight to BCrypt.
//!
//! Windows host only: the extern declarations link `bcrypt`.

use crate::status::NtStatus;

/// CNG algorithm handles are opaque `HANDLE`s.
type BcryptHandle = *mut core::ffi::c_void;

#[allow(
    non_snake_case,
    reason = "these are bcrypt.dll export names and must link verbatim"
)]
#[link(name = "bcrypt")]
extern "system" {
    fn BCryptOpenAlgorithmProvider(
        ph_algorithm: *mut BcryptHandle,
        psz_alg_id: *const u16,
        psz_implementation: *const u16,
        dw_flags: u32,
    ) -> i32;

    fn BCryptCreateHash(
        h_algorithm: BcryptHandle,
        ph_hash: *mut BcryptHandle,
        pb_secret: *const u8,
        cb_secret: u32,
        pb_data: *const u8,
        cb_data: u32,
        dw_flags: u32,
    ) -> i32;

    fn BCryptHashData(
        h_hash: BcryptHandle,
        pb_input: *const u8,
        cb_input: u32,
        dw_flags: u32,
    ) -> i32;

    fn BCryptFinishHash(
        h_hash: BcryptHandle,
        pb_output: *mut u8,
        cb_output: u32,
        dw_flags: u32,
    ) -> i32;

    fn BCryptDestroyHash(h_hash: BcryptHandle) -> i32;

    fn BCryptCloseAlgorithmProvider(h_algorithm: BcryptHandle, dw_flags: u32) -> i32;
}

/// UTF-16 encoding of `L"SHA256"` with its NUL terminator.
const BCRYPT_SHA256_ALGORITHM: [u16; 7] = [0x0053, 0x0048, 0x0041, 0x0032, 0x0035, 0x0036, 0x0000];

/// UTF-16 encoding of `L"SHA1"` with its NUL terminator.
const BCRYPT_SHA1_ALGORITHM: [u16; 5] = [0x0053, 0x0048, 0x0041, 0x0031, 0x0000];

/// One-shot SHA-256 over `data` into `out`. Mirrors `bcrypt_sha256_block`
/// (reference SECTION 6): open provider, create hash, feed data, finish,
/// destroy hash, close provider — each BCrypt failure returned as-is.
pub fn bcrypt_sha256_block(data: &[u8], out: &mut [u8; 32]) -> NtStatus {
    let mut alg: BcryptHandle = core::ptr::null_mut();
    // SAFETY: `alg` is a valid out-param; the algorithm id and the null
    // implementation pointer are static, NUL-terminated literals; flags 0.
    let mut s = unsafe {
        BCryptOpenAlgorithmProvider(
            &mut alg,
            BCRYPT_SHA256_ALGORITHM.as_ptr(),
            core::ptr::null(),
            0,
        )
    };
    if !NtStatus(s).is_ok() {
        return NtStatus(s);
    }

    let mut hash: BcryptHandle = core::ptr::null_mut();
    // SAFETY: `alg` came from a successful open above; no secret/data; flags 0.
    s = unsafe {
        BCryptCreateHash(
            alg,
            &mut hash,
            core::ptr::null(),
            0,
            core::ptr::null(),
            0,
            0,
        )
    };
    if NtStatus(s).is_ok() {
        // SAFETY: `hash` came from a successful create above; `data` and its
        // length are the caller's; flags 0.
        s = unsafe { BCryptHashData(hash, data.as_ptr(), data.len() as u32, 0) };
        if NtStatus(s).is_ok() {
            // SAFETY: `hash` is live and `out` is exactly the 32 bytes
            // BCryptFinishHash writes for SHA-256; flags 0.
            s = unsafe { BCryptFinishHash(hash, out.as_mut_ptr(), 32, 0) };
        }
        // SAFETY: `hash` was created above; destroying it is always sound.
        unsafe { BCryptDestroyHash(hash) };
    }
    // SAFETY: `alg` was opened above; closing it is always sound.
    unsafe { BCryptCloseAlgorithmProvider(alg, 0) };

    NtStatus(s)
}

/// One-shot SHA-1 over `data` into `out`. Mirrors `bcrypt_sha1_block`
/// (reference SECTION 6), the TPM 1.2 fallback hashing path.
pub fn bcrypt_sha1_block(data: &[u8], out: &mut [u8; 20]) -> NtStatus {
    let mut alg: BcryptHandle = core::ptr::null_mut();
    // SAFETY: `alg` is a valid out-param; the algorithm id and the null
    // implementation pointer are static, NUL-terminated literals; flags 0.
    let mut s = unsafe {
        BCryptOpenAlgorithmProvider(
            &mut alg,
            BCRYPT_SHA1_ALGORITHM.as_ptr(),
            core::ptr::null(),
            0,
        )
    };
    if !NtStatus(s).is_ok() {
        return NtStatus(s);
    }

    let mut hash: BcryptHandle = core::ptr::null_mut();
    // SAFETY: `alg` came from a successful open above; no secret/data; flags 0.
    s = unsafe {
        BCryptCreateHash(
            alg,
            &mut hash,
            core::ptr::null(),
            0,
            core::ptr::null(),
            0,
            0,
        )
    };
    if NtStatus(s).is_ok() {
        // SAFETY: `hash` came from a successful create above; `data` and its
        // length are the caller's; flags 0.
        s = unsafe { BCryptHashData(hash, data.as_ptr(), data.len() as u32, 0) };
        if NtStatus(s).is_ok() {
            // SAFETY: `hash` is live and `out` is exactly the 20 bytes
            // BCryptFinishHash writes for SHA-1; flags 0.
            s = unsafe { BCryptFinishHash(hash, out.as_mut_ptr(), 20, 0) };
        }
        // SAFETY: `hash` was created above; destroying it is always sound.
        unsafe { BCryptDestroyHash(hash) };
    }
    // SAFETY: `alg` was opened above; closing it is always sound.
    unsafe { BCryptCloseAlgorithmProvider(alg, 0) };

    NtStatus(s)
}

/// Streaming-style SHA-256 for the PCR replay engine (reference
/// `bcrypt_sha256_chain`, SECTION 6): with `prev_state` `None` it degenerates
/// to one-shot `bcrypt_sha256_block`; otherwise it accumulates into
/// `prev_state`, hashing `data` first when it is not exactly 32 bytes, so
/// the chained input is always `prev_state || <32-byte block>`.
pub fn bcrypt_sha256_chain(
    prev_state: Option<&[u8; 32]>,
    data: &[u8],
    out: &mut [u8; 32],
) -> NtStatus {
    let Some(prev) = prev_state else {
        return bcrypt_sha256_block(data, out);
    };
    let mut concat = [0u8; 64];
    concat[..32].copy_from_slice(prev);
    if data.len() != 32 {
        let mut scratch = [0u8; 32];
        let s = bcrypt_sha256_block(data, &mut scratch);
        if !s.is_ok() {
            return s;
        }
        concat[32..].copy_from_slice(&scratch);
    } else {
        concat[32..].copy_from_slice(data);
    }
    bcrypt_sha256_block(&concat, out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chain_without_prev_is_one_shot() {
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        assert!(bcrypt_sha256_chain(None, b"abc", &mut a).is_ok());
        assert!(bcrypt_sha256_block(b"abc", &mut b).is_ok());
        assert_eq!(a, b);
    }

    #[test]
    fn chain_with_prev_hashes_digest_of_input() {
        let mut prev = [0u8; 32];
        assert!(bcrypt_sha256_block(b"abc", &mut prev).is_ok());
        let mut out = [0u8; 32];
        assert!(bcrypt_sha256_chain(Some(&prev), b"xyz", &mut out).is_ok());
        // The len != 32 branch hashes the data into a scratch first, so the
        // chained input is prev || SHA256(data).
        let mut scratch = [0u8; 32];
        assert!(bcrypt_sha256_block(b"xyz", &mut scratch).is_ok());
        let mut concat = [0u8; 64];
        concat[..32].copy_from_slice(&prev);
        concat[32..].copy_from_slice(&scratch);
        let mut expect = [0u8; 32];
        assert!(bcrypt_sha256_block(&concat, &mut expect).is_ok());
        assert_eq!(out, expect);
    }

    #[test]
    fn chain_with_32_byte_data_skips_intermediate_hash() {
        // The `len == 32` branch concatenates prev and data directly.
        let prev = [7u8; 32];
        let data = [9u8; 32];
        let mut out = [0u8; 32];
        assert!(bcrypt_sha256_chain(Some(&prev), &data, &mut out).is_ok());
        let mut concat = [0u8; 64];
        concat[..32].copy_from_slice(&prev);
        concat[32..].copy_from_slice(&data);
        let mut expect = [0u8; 32];
        assert!(bcrypt_sha256_block(&concat, &mut expect).is_ok());
        assert_eq!(out, expect);
    }

    #[test]
    fn sha256_abc() {
        let mut out = [0u8; 32];
        assert!(bcrypt_sha256_block(b"abc", &mut out).is_ok());
        assert_eq!(
            out,
            [
                0xBA, 0x78, 0x16, 0xBF, 0x8F, 0x01, 0xCF, 0xEA, 0x41, 0x41, 0x40, 0xDE, 0x5D, 0xAE,
                0x22, 0x23, 0xB0, 0x03, 0x61, 0xA3, 0x96, 0x17, 0x7A, 0x9C, 0xB4, 0x10, 0xFF, 0x61,
                0xF2, 0x00, 0x15, 0xAD,
            ]
        );
    }

    #[test]
    fn sha256_empty() {
        let mut out = [0u8; 32];
        assert!(bcrypt_sha256_block(b"", &mut out).is_ok());
        assert_eq!(
            out,
            [
                0xE3, 0xB0, 0xC4, 0x42, 0x98, 0xFC, 0x1C, 0x14, 0x9A, 0xFB, 0xF4, 0xC8, 0x99, 0x6F,
                0xB9, 0x24, 0x27, 0xAE, 0x41, 0xE4, 0x64, 0x9B, 0x93, 0x4C, 0xA4, 0x95, 0x99, 0x1B,
                0x78, 0x52, 0xB8, 0x55,
            ]
        );
    }

    #[test]
    fn sha1_abc() {
        let mut out = [0u8; 20];
        assert!(bcrypt_sha1_block(b"abc", &mut out).is_ok());
        assert_eq!(
            out,
            [
                0xA9, 0x99, 0x3E, 0x36, 0x47, 0x06, 0x81, 0x6A, 0xBA, 0x3E, 0x25, 0x71, 0x78, 0x50,
                0xC2, 0x6C, 0x9C, 0xD0, 0xD8, 0x9D,
            ]
        );
    }

    #[test]
    fn sha1_empty() {
        let mut out = [0u8; 20];
        assert!(bcrypt_sha1_block(b"", &mut out).is_ok());
        assert_eq!(
            out,
            [
                0xDA, 0x39, 0xA3, 0xEE, 0x5E, 0x6B, 0x4B, 0x0D, 0x32, 0x55, 0xBF, 0xEF, 0x95, 0x60,
                0x18, 0x90, 0xAF, 0xD8, 0x07, 0x09,
            ]
        );
    }
}
