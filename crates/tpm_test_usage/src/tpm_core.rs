//! 1:1 port of `02_tpm_core.cpp` sections 9, 10, 11, and 13:
//! TPM 2.0 command builders, PCR readers, capability helpers, and
//! `pcr0_pattern_emulator_hint` with the exact same branches, bounds checks,
//! and `NtStatus` / `TpmReason` transitions as `no33l/vgk-platform-security`.

use crate::{
    foundation::{
        EkRecord, TpmReason, TPM_ALG_NULL, TPM_ALG_SHA256, TPM_CAP_TPM_PROPERTIES,
        TPM_CC_ACTIVATE_CREDENTIAL, TPM_CC_CERTIFY, TPM_CC_GET_CAPABILITY, TPM_CC_NV_READ,
        TPM_CC_NV_READ_PUBLIC, TPM_CC_PCR_READ, TPM_CC_QUOTE, TPM_CC_READ_PUBLIC, TPM_CC_SELF_TEST,
        TPM_PT_FIRMWARE_VERSION_1, TPM_PT_FIRMWARE_VERSION_2, TPM_PT_MANUFACTURER,
        TPM_PT_NV_BUFFER_MAX, TPM_RC_SUCCESS, TPM_RH_ENDORSEMENT, TPM_RS_PW, TPM_ST_NO_SESSIONS,
        TPM_ST_SESSIONS,
    },
    platform::{update_wire_digest, TpmTransport},
    status::NtStatus,
};

/// Packed TPM 2.0 wire header size: tag(2) + size(4) + code(4).
pub const TPM2_HEADER_SIZE: usize = 10;

/// TCG `TPM_CC_StartAuthSession` (note `foundation.rs` carries `0x159`).
const TCG_CC_START_AUTH_SESSION: u32 = 0x0000_0176;
/// TCG `TPM_CC_PolicyPCR` (note `foundation.rs` carries `0x13F`).
const TCG_CC_POLICY_PCR: u32 = 0x0000_017F;
/// TCG `TPM_CC_FlushContext` (note `foundation.rs` carries `0x120`).
const TCG_CC_FLUSH_CONTEXT: u32 = 0x0000_0165;

/// Reads a big-endian `u16` from `buf[off..off+2]`.
#[must_use]
pub fn peek_be16(buf: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([buf[off], buf[off + 1]])
}

/// Reads a big-endian `u32` from `buf[off..off+4]`.
#[must_use]
pub fn peek_be32(buf: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

fn put_be16(buf: &mut [u8], pos: &mut usize, val: u16) {
    buf[*pos..*pos + 2].copy_from_slice(&val.to_be_bytes());
    *pos += 2;
}

fn put_be32(buf: &mut [u8], pos: &mut usize, val: u32) {
    buf[*pos..*pos + 4].copy_from_slice(&val.to_be_bytes());
    *pos += 4;
}

// ============================================================================
// SECTION 9 -- TPM 2.0 command builders (exact branches from 02_tpm_core.cpp)
// ============================================================================

/// Builds a 14-byte `TPM2_ReadPublic` command for `ek_handle`.
pub fn tpm2_build_read_public(ek_handle: u32, cmd_out: &mut [u8]) -> Result<usize, NtStatus> {
    if cmd_out.len() < 14 {
        return Err(NtStatus::BUFFER_TOO_SMALL);
    }
    let mut p = 0;
    put_be16(cmd_out, &mut p, TPM_ST_NO_SESSIONS);
    put_be32(cmd_out, &mut p, 14);
    put_be32(cmd_out, &mut p, TPM_CC_READ_PUBLIC);
    put_be32(cmd_out, &mut p, ek_handle);
    Ok(p)
}

/// Builds a 22-byte `TPM2_GetCapability` command.
pub fn tpm2_build_get_capability(
    cap: u32,
    prop: u32,
    count: u32,
    cmd_out: &mut [u8],
) -> Result<usize, NtStatus> {
    if cmd_out.len() < 22 {
        return Err(NtStatus::BUFFER_TOO_SMALL);
    }
    let mut p = 0;
    put_be16(cmd_out, &mut p, TPM_ST_NO_SESSIONS);
    put_be32(cmd_out, &mut p, 22);
    put_be32(cmd_out, &mut p, TPM_CC_GET_CAPABILITY);
    put_be32(cmd_out, &mut p, cap);
    put_be32(cmd_out, &mut p, prop);
    put_be32(cmd_out, &mut p, count);
    Ok(p)
}

/// Builds a 14-byte `TPM2_NV_ReadPublic` command for `nv_index`.
pub fn tpm2_build_nv_read_public(nv_index: u32, cmd_out: &mut [u8]) -> Result<usize, NtStatus> {
    if cmd_out.len() < 14 {
        return Err(NtStatus::BUFFER_TOO_SMALL);
    }
    let mut p = 0;
    put_be16(cmd_out, &mut p, TPM_ST_NO_SESSIONS);
    put_be32(cmd_out, &mut p, 14);
    put_be32(cmd_out, &mut p, TPM_CC_NV_READ_PUBLIC);
    put_be32(cmd_out, &mut p, nv_index);
    Ok(p)
}

/// Builds a 35-byte `TPM2_NV_Read` command with `auth_handle` and a null-auth
/// password session (`TPM_RS_PW`).
pub fn tpm2_build_nv_read(
    auth_handle: u32,
    nv_index: u32,
    size: u16,
    offset: u16,
    cmd_out: &mut [u8],
) -> Result<usize, NtStatus> {
    const REQUIRED: usize = 35;
    if cmd_out.len() < REQUIRED {
        return Err(NtStatus::BUFFER_TOO_SMALL);
    }
    let mut p = 0;
    put_be16(cmd_out, &mut p, TPM_ST_SESSIONS);
    put_be32(cmd_out, &mut p, REQUIRED as u32);
    put_be32(cmd_out, &mut p, TPM_CC_NV_READ);
    put_be32(cmd_out, &mut p, auth_handle);
    put_be32(cmd_out, &mut p, nv_index);
    put_be32(cmd_out, &mut p, 9);
    put_be32(cmd_out, &mut p, TPM_RS_PW);
    put_be16(cmd_out, &mut p, 0);
    cmd_out[p] = 0;
    p += 1;
    put_be16(cmd_out, &mut p, 0);
    put_be16(cmd_out, &mut p, size);
    put_be16(cmd_out, &mut p, offset);
    Ok(p)
}

/// Builds an 11-byte `TPM2_SelfTest` command (`full_test = true` -> 1).
pub fn tpm2_build_self_test(full_test: bool, cmd_out: &mut [u8]) -> Result<usize, NtStatus> {
    if cmd_out.len() < 11 {
        return Err(NtStatus::BUFFER_TOO_SMALL);
    }
    let mut p = 0;
    put_be16(cmd_out, &mut p, TPM_ST_NO_SESSIONS);
    put_be32(cmd_out, &mut p, 11);
    put_be32(cmd_out, &mut p, TPM_CC_SELF_TEST);
    cmd_out[p] = u8::from(full_test);
    p += 1;
    Ok(p)
}

/// Builds a `TPM2_PCR_Read` command selecting one bank + 3-byte PCR bitmap.
pub fn tpm2_build_pcr_read(
    bank: u16,
    bm_lo: u8,
    bm_mid: u8,
    bm_hi: u8,
    cmd_out: &mut [u8],
) -> Result<usize, NtStatus> {
    const TOTAL: usize = TPM2_HEADER_SIZE + 4 + 6;
    if cmd_out.len() < TOTAL {
        return Err(NtStatus::BUFFER_TOO_SMALL);
    }
    let mut p = 0;
    put_be16(cmd_out, &mut p, TPM_ST_NO_SESSIONS);
    put_be32(cmd_out, &mut p, TOTAL as u32);
    put_be32(cmd_out, &mut p, TPM_CC_PCR_READ);
    put_be32(cmd_out, &mut p, 1);
    put_be16(cmd_out, &mut p, bank);
    cmd_out[p] = 3;
    p += 1;
    cmd_out[p] = bm_lo;
    p += 1;
    cmd_out[p] = bm_mid;
    p += 1;
    cmd_out[p] = bm_hi;
    p += 1;
    Ok(p)
}

/// Builds a `TPM2_StartAuthSession` command (`nonce_caller.len() >= 16`).
#[allow(clippy::too_many_arguments)]
pub fn tpm2_build_start_auth_session(
    tpm_key: u32,
    bind: u32,
    nonce_caller: &[u8],
    enc_salt: &[u8],
    session_type: u8,
    sym_alg: u16,
    sym_key_bits: u16,
    sym_mode: u16,
    auth_hash: u16,
    cmd_out: &mut [u8],
) -> Result<usize, NtStatus> {
    if nonce_caller.len() < 16 {
        return Err(NtStatus::INVALID_PARAMETER);
    }
    let sym_def_bytes = if sym_alg == TPM_ALG_NULL { 2 } else { 6 };
    let total = TPM2_HEADER_SIZE
        + 4
        + 4
        + 2
        + nonce_caller.len()
        + 2
        + enc_salt.len()
        + 1
        + sym_def_bytes
        + 2;
    if cmd_out.len() < total {
        return Err(NtStatus::BUFFER_TOO_SMALL);
    }
    let mut p = 0;
    put_be16(cmd_out, &mut p, TPM_ST_NO_SESSIONS);
    put_be32(cmd_out, &mut p, total as u32);
    put_be32(cmd_out, &mut p, TCG_CC_START_AUTH_SESSION);
    put_be32(cmd_out, &mut p, tpm_key);
    put_be32(cmd_out, &mut p, bind);
    put_be16(cmd_out, &mut p, nonce_caller.len() as u16);
    cmd_out[p..p + nonce_caller.len()].copy_from_slice(nonce_caller);
    p += nonce_caller.len();
    put_be16(cmd_out, &mut p, enc_salt.len() as u16);
    if !enc_salt.is_empty() {
        cmd_out[p..p + enc_salt.len()].copy_from_slice(enc_salt);
        p += enc_salt.len();
    }
    cmd_out[p] = session_type;
    p += 1;
    put_be16(cmd_out, &mut p, sym_alg);
    if sym_alg != TPM_ALG_NULL {
        put_be16(cmd_out, &mut p, sym_key_bits);
        put_be16(cmd_out, &mut p, sym_mode);
    }
    put_be16(cmd_out, &mut p, auth_hash);
    Ok(p)
}

/// Builds a `TPM2_PolicyPCR` command.
#[allow(clippy::too_many_arguments)]
pub fn tpm2_build_policy_pcr(
    policy_session: u32,
    pcr_digest: &[u8],
    bank: u16,
    bm_lo: u8,
    bm_mid: u8,
    bm_hi: u8,
    cmd_out: &mut [u8],
) -> Result<usize, NtStatus> {
    let total = TPM2_HEADER_SIZE + 4 + 2 + pcr_digest.len() + 4 + 6;
    if cmd_out.len() < total {
        return Err(NtStatus::BUFFER_TOO_SMALL);
    }
    let mut p = 0;
    put_be16(cmd_out, &mut p, TPM_ST_NO_SESSIONS);
    put_be32(cmd_out, &mut p, total as u32);
    put_be32(cmd_out, &mut p, TCG_CC_POLICY_PCR);
    put_be32(cmd_out, &mut p, policy_session);
    put_be16(cmd_out, &mut p, pcr_digest.len() as u16);
    if !pcr_digest.is_empty() {
        cmd_out[p..p + pcr_digest.len()].copy_from_slice(pcr_digest);
        p += pcr_digest.len();
    }
    put_be32(cmd_out, &mut p, 1);
    put_be16(cmd_out, &mut p, bank);
    cmd_out[p] = 3;
    p += 1;
    cmd_out[p] = bm_lo;
    p += 1;
    cmd_out[p] = bm_mid;
    p += 1;
    cmd_out[p] = bm_hi;
    p += 1;
    Ok(p)
}

/// Builds a `TPM2_Quote` command with a `TPM_RS_PW` session.
#[allow(clippy::too_many_arguments)]
pub fn tpm2_build_quote(
    sign_handle: u32,
    nonce: &[u8],
    scheme: u16,
    hash_alg: u16,
    bank: u16,
    bm_lo: u8,
    bm_mid: u8,
    bm_hi: u8,
    cmd_out: &mut [u8],
) -> Result<usize, NtStatus> {
    let scheme_bytes = if scheme == TPM_ALG_NULL { 2 } else { 4 };
    let total = TPM2_HEADER_SIZE + 4 + 4 + 9 + 2 + nonce.len() + scheme_bytes + 4 + 6;
    if cmd_out.len() < total {
        return Err(NtStatus::BUFFER_TOO_SMALL);
    }
    let mut p = 0;
    put_be16(cmd_out, &mut p, TPM_ST_SESSIONS);
    put_be32(cmd_out, &mut p, total as u32);
    put_be32(cmd_out, &mut p, TPM_CC_QUOTE);
    put_be32(cmd_out, &mut p, sign_handle);
    put_be32(cmd_out, &mut p, 9);
    put_be32(cmd_out, &mut p, TPM_RS_PW);
    put_be16(cmd_out, &mut p, 0);
    cmd_out[p] = 0;
    p += 1;
    put_be16(cmd_out, &mut p, 0);
    put_be16(cmd_out, &mut p, nonce.len() as u16);
    cmd_out[p..p + nonce.len()].copy_from_slice(nonce);
    p += nonce.len();
    put_be16(cmd_out, &mut p, scheme);
    if scheme != TPM_ALG_NULL {
        put_be16(cmd_out, &mut p, hash_alg);
    }
    put_be32(cmd_out, &mut p, 1);
    put_be16(cmd_out, &mut p, bank);
    cmd_out[p] = 3;
    p += 1;
    cmd_out[p] = bm_lo;
    p += 1;
    cmd_out[p] = bm_mid;
    p += 1;
    cmd_out[p] = bm_hi;
    p += 1;
    Ok(p)
}

/// Builds a `TPM2_Certify` command with two `TPM_RS_PW` sessions.
pub fn tpm2_build_certify(
    object_handle: u32,
    sign_handle: u32,
    nonce: &[u8],
    scheme: u16,
    hash_alg: u16,
    cmd_out: &mut [u8],
) -> Result<usize, NtStatus> {
    let scheme_bytes = if scheme == TPM_ALG_NULL { 2 } else { 4 };
    let total = TPM2_HEADER_SIZE + 4 + 4 + 4 + 18 + 2 + nonce.len() + scheme_bytes;
    if cmd_out.len() < total {
        return Err(NtStatus::BUFFER_TOO_SMALL);
    }
    let mut p = 0;
    put_be16(cmd_out, &mut p, TPM_ST_SESSIONS);
    put_be32(cmd_out, &mut p, total as u32);
    put_be32(cmd_out, &mut p, TPM_CC_CERTIFY);
    put_be32(cmd_out, &mut p, object_handle);
    put_be32(cmd_out, &mut p, sign_handle);
    put_be32(cmd_out, &mut p, 18);
    for _ in 0..2 {
        put_be32(cmd_out, &mut p, TPM_RS_PW);
        put_be16(cmd_out, &mut p, 0);
        cmd_out[p] = 0;
        p += 1;
        put_be16(cmd_out, &mut p, 0);
    }
    put_be16(cmd_out, &mut p, nonce.len() as u16);
    cmd_out[p..p + nonce.len()].copy_from_slice(nonce);
    p += nonce.len();
    put_be16(cmd_out, &mut p, scheme);
    if scheme != TPM_ALG_NULL {
        put_be16(cmd_out, &mut p, hash_alg);
    }
    Ok(p)
}

/// Builds a `TPM2_ActivateCredential` command.
pub fn tpm2_build_activate_credential(
    activate_handle: u32,
    key_handle: u32,
    key_session_handle: u32,
    cred_blob: &[u8],
    secret: &[u8],
    cmd_out: &mut [u8],
) -> Result<usize, NtStatus> {
    let total = TPM2_HEADER_SIZE + 4 + 4 + 4 + 18 + 2 + cred_blob.len() + 2 + secret.len();
    if cmd_out.len() < total {
        return Err(NtStatus::BUFFER_TOO_SMALL);
    }
    let mut p = 0;
    put_be16(cmd_out, &mut p, TPM_ST_SESSIONS);
    put_be32(cmd_out, &mut p, total as u32);
    put_be32(cmd_out, &mut p, TPM_CC_ACTIVATE_CREDENTIAL);
    put_be32(cmd_out, &mut p, activate_handle);
    put_be32(cmd_out, &mut p, key_handle);
    put_be32(cmd_out, &mut p, 18);
    // Session 1: password on activateHandle
    put_be32(cmd_out, &mut p, TPM_RS_PW);
    put_be16(cmd_out, &mut p, 0);
    cmd_out[p] = 0;
    p += 1;
    put_be16(cmd_out, &mut p, 0);
    // Session 2: password or policy on keyHandle
    put_be32(cmd_out, &mut p, key_session_handle);
    put_be16(cmd_out, &mut p, 0);
    cmd_out[p] = u8::from(key_session_handle != TPM_RS_PW);
    p += 1;
    put_be16(cmd_out, &mut p, 0);
    put_be16(cmd_out, &mut p, cred_blob.len() as u16);
    cmd_out[p..p + cred_blob.len()].copy_from_slice(cred_blob);
    p += cred_blob.len();
    put_be16(cmd_out, &mut p, secret.len() as u16);
    cmd_out[p..p + secret.len()].copy_from_slice(secret);
    p += secret.len();
    Ok(p)
}

/// Builds a 14-byte `TPM2_FlushContext` command.
pub fn tpm2_build_flush_context(handle: u32, cmd_out: &mut [u8]) -> Result<usize, NtStatus> {
    if cmd_out.len() < 14 {
        return Err(NtStatus::BUFFER_TOO_SMALL);
    }
    let mut p = 0;
    put_be16(cmd_out, &mut p, TPM_ST_NO_SESSIONS);
    put_be32(cmd_out, &mut p, 14);
    put_be32(cmd_out, &mut p, TCG_CC_FLUSH_CONTEXT);
    put_be32(cmd_out, &mut p, handle);
    Ok(p)
}

// ============================================================================
// SECTION 11 & 13 -- PCR readers, capabilities, emulator hint
// ============================================================================

/// Reads a single SHA-256 PCR (`0..24`) through `transport`.
pub fn tpm2_read_pcr_sha256(
    transport: &mut impl TpmTransport,
    pcr_index: u32,
    out: &mut [u8; 32],
) -> NtStatus {
    if pcr_index >= 24 {
        return NtStatus::INVALID_PARAMETER;
    }
    let bm_lo = if pcr_index < 8 { 1u8 << pcr_index } else { 0 };
    let bm_mid = if (8..16).contains(&pcr_index) {
        1u8 << (pcr_index - 8)
    } else {
        0
    };
    let bm_hi = if pcr_index >= 16 {
        1u8 << (pcr_index - 16)
    } else {
        0
    };
    let mut cmd = [0u8; 32];
    let cmd_len = match tpm2_build_pcr_read(TPM_ALG_SHA256, bm_lo, bm_mid, bm_hi, &mut cmd) {
        Ok(n) => n,
        Err(s) => return s,
    };
    let mut rsp = [0u8; 256];
    let (s, used) = transport.submit(&cmd[..cmd_len], &mut rsp);
    let used = used as usize;
    if !s.is_ok() {
        return s;
    }
    let min_len = TPM2_HEADER_SIZE + 4 + 4 + 6 + 6 + 32;
    if used < min_len {
        return NtStatus::INVALID_BUFFER_SIZE;
    }
    if peek_be32(&rsp, 6) != TPM_RC_SUCCESS {
        return NtStatus::DEVICE_DATA_ERROR;
    }
    let off = TPM2_HEADER_SIZE + 4 + 4 + 6 + 4 + 2;
    out.copy_from_slice(&rsp[off..off + 32]);
    NtStatus::SUCCESS
}

/// Reads `TPM_PT_*` via `TPM2_GetCapability(TPM_CAP_TPM_PROPERTIES)`.
pub fn tpm_get_property(
    transport: &mut impl TpmTransport,
    rec: &mut EkRecord,
    property: u32,
) -> Result<u32, NtStatus> {
    let mut cmd = [0u8; 32];
    let cmd_len = tpm2_build_get_capability(TPM_CAP_TPM_PROPERTIES, property, 1, &mut cmd)?;
    let mut rsp = [0u8; 128];
    let (s, used) = transport.submit(&cmd[..cmd_len], &mut rsp);
    let used = used as usize;
    if !s.is_ok() || used < TPM2_HEADER_SIZE + 17 {
        rec.reason = TpmReason::CapabilityFailed;
        return Err(if s.is_ok() {
            NtStatus::INVALID_BUFFER_SIZE
        } else {
            s
        });
    }
    let _ = update_wire_digest(rec, &rsp[..used]);
    let rc = peek_be32(&rsp, 6);
    if rc != TPM_RC_SUCCESS {
        rec.last_tpm_rc = rc;
        rec.reason = TpmReason::CapabilityFailed;
        return Err(NtStatus::DEVICE_DATA_ERROR);
    }
    Ok(peek_be32(&rsp, TPM2_HEADER_SIZE + 13))
}

/// Queries `TPM_PT_NV_BUFFER_MAX`, clamped to `[64, 1024]` as in
/// `02_tpm_core.cpp`.
pub fn nv_buffer_max(transport: &mut impl TpmTransport, rec: &mut EkRecord) -> u32 {
    match tpm_get_property(transport, rec, TPM_PT_NV_BUFFER_MAX) {
        Ok(v) if (64..=1024).contains(&v) => v,
        Ok(v) if v > 1024 => 1024,
        _ => 512,
    }
}

/// Populates manufacturer ID and firmware versions in `rec` (SECTION 13).
pub fn tpm_firmware_facts(transport: &mut impl TpmTransport, rec: &mut EkRecord) -> NtStatus {
    if let Ok(manuf) = tpm_get_property(transport, rec, TPM_PT_MANUFACTURER) {
        let bytes = manuf.to_be_bytes();
        rec.manufacturer_id[..4].copy_from_slice(&bytes);
        rec.manufacturer_id[4] = 0;
    } else {
        return NtStatus::DEVICE_DATA_ERROR;
    }
    if let Ok(fw1) = tpm_get_property(transport, rec, TPM_PT_FIRMWARE_VERSION_1) {
        rec.firmware_version_hi = fw1;
    }
    if let Ok(fw2) = tpm_get_property(transport, rec, TPM_PT_FIRMWARE_VERSION_2) {
        rec.firmware_version_lo = fw2;
    }
    NtStatus::SUCCESS
}

/// Exact port of `pcr0_pattern_emulator_hint` (SECTION 16): flags an emulator
/// when PCR0 SHA-256 is all `0x00` or all `0xFF`.
pub fn pcr0_pattern_emulator_hint(transport: &mut impl TpmTransport, rec: &mut EkRecord) -> bool {
    let mut pcr0 = [0u8; 32];
    if !tpm2_read_pcr_sha256(transport, 0, &mut pcr0).is_ok() {
        return false;
    }
    let _ = update_wire_digest(rec, &pcr0);
    let mut a = 0u8;
    let mut b = 0xFFu8;
    for byte in pcr0 {
        a |= byte;
        b &= byte;
    }
    if a == 0 || b == 0xFF {
        rec.emulator_detected = true;
        return true;
    }
    false
}

/// Reference default auth handle (`TPM_RH_ENDORSEMENT`) used by
/// `extract_ek_certificate`.
pub const DEFAULT_NV_READ_AUTH: u32 = TPM_RH_ENDORSEMENT;
