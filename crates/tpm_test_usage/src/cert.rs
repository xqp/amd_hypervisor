//! 1:1 port of `02_tpm_core.cpp` sections 14, 15, 16 (ASN.1 DER walker,
//! TCG EK X.509 certificate profile validator, chunked NV EK-cert extraction)
//! and `05_tpm_extended.cpp` sections 50 & 51 (`TPM2_Certify` response parser,
//! Microsoft AIK CA root pinning).

use crate::{
    foundation::{
        EkRecord, TpmReason, ASN1_TAG_BOOLEAN, ASN1_TAG_OCTET_STRING, ASN1_TAG_OID,
        ASN1_TAG_SEQUENCE, ASN1_TAG_SET, OID_BASIC_CONSTRAINTS, OID_EXT_KEY_USAGE, OID_SAN,
        OID_TCG_EKCERT, OID_TPM_MANUFACTURER, OID_TPM_MODEL, OID_TPM_VERSION,
        PINNED_MICROSOFT_ROOTS, TPM_ALG_ECDSA, TPM_ALG_RSAPSS, TPM_ALG_RSASSA, TPM_EK_CERT_MAX,
        TPM_GENERATED_VALUE, TPM_RC_NV_NOT_AVAILABLE, TPM_RC_SUCCESS,
    },
    platform::{update_wire_digest, TpmTransport},
    sha::{bcrypt_sha1_block, bcrypt_sha256_block},
    status::NtStatus,
    tpm_core::{
        nv_buffer_max, peek_be16, peek_be32, tpm2_build_nv_read, tpm2_build_nv_read_public,
        TPM2_HEADER_SIZE,
    },
};

/// `TPM_ST_ATTEST_CERTIFY`.
pub const TPM_ST_ATTEST_CERTIFY: u16 = 0x8017;

/// Zero-copy slice over one ASN.1 DER value span (SECTION 14).
#[derive(Clone, Copy, Debug)]
pub struct Asn1View<'a> {
    /// Value bytes inside the DER buffer.
    pub data: &'a [u8],
}

/// Exact port of `asn1_read_tlv` (SECTION 14).
pub fn asn1_read_tlv<'a>(buf: &'a [u8], cursor: &mut usize) -> Option<(u8, Asn1View<'a>)> {
    if *cursor >= buf.len() {
        return None;
    }
    let tag = buf[*cursor];
    *cursor += 1;
    if *cursor >= buf.len() {
        return None;
    }
    let first = buf[*cursor];
    *cursor += 1;
    let len: usize = if first < 0x80 {
        usize::from(first)
    } else {
        let nlen = usize::from(first & 0x7F);
        if nlen == 0 || nlen > 4 || *cursor + nlen > buf.len() {
            return None;
        }
        let mut v = 0usize;
        for _ in 0..nlen {
            v = (v << 8) | usize::from(buf[*cursor]);
            *cursor += 1;
        }
        v
    };
    if *cursor + len > buf.len() {
        return None;
    }
    let data = &buf[*cursor..*cursor + len];
    *cursor += len;
    Some((tag, Asn1View { data }))
}

/// Exact port of `asn1_oid_equals` (SECTION 14).
#[must_use]
pub fn asn1_oid_equals(v: Asn1View<'_>, expected: &[u8]) -> bool {
    v.data == expected
}

/// Exact port of `cert_parse_san_inner` (SECTION 15).
pub fn cert_parse_san_inner(data: &[u8], rec: &mut EkRecord) -> bool {
    let mut p = 0;
    let Some((tag, value)) = asn1_read_tlv(data, &mut p) else {
        return false;
    };
    if tag != ASN1_TAG_SEQUENCE {
        return false;
    }
    let mut gn_p = 0;
    while gn_p < value.data.len() {
        let Some((gn_tag, gn_val)) = asn1_read_tlv(value.data, &mut gn_p) else {
            return false;
        };
        if gn_tag != 0xA4 {
            continue;
        }
        let mut dn_p = 0;
        let Some((dn_tag, dn_seq)) = asn1_read_tlv(gn_val.data, &mut dn_p) else {
            return false;
        };
        if dn_tag != ASN1_TAG_SEQUENCE {
            return false;
        }
        let mut rdn_p = 0;
        while rdn_p < dn_seq.data.len() {
            let Some((set_tag, set_val)) = asn1_read_tlv(dn_seq.data, &mut rdn_p) else {
                return false;
            };
            if set_tag != ASN1_TAG_SET {
                continue;
            }
            let mut atv_p = 0;
            let Some((atv_tag, atv_seq)) = asn1_read_tlv(set_val.data, &mut atv_p) else {
                continue;
            };
            if atv_tag != ASN1_TAG_SEQUENCE {
                continue;
            }
            let mut tv_p = 0;
            let Some((oid_tag, oid_val)) = asn1_read_tlv(atv_seq.data, &mut tv_p) else {
                continue;
            };
            if oid_tag != ASN1_TAG_OID {
                continue;
            }
            let Some((_str_tag, str_val)) = asn1_read_tlv(atv_seq.data, &mut tv_p) else {
                return false;
            };
            if asn1_oid_equals(oid_val, &OID_TPM_MANUFACTURER) {
                let n = str_val.data.len().min(rec.cert_tpm_manuf.len() - 1);
                rec.cert_tpm_manuf[..n].copy_from_slice(&str_val.data[..n]);
                rec.cert_tpm_manuf[n] = 0;
            } else if asn1_oid_equals(oid_val, &OID_TPM_MODEL) {
                let n = str_val.data.len().min(rec.cert_tpm_model.len() - 1);
                rec.cert_tpm_model[..n].copy_from_slice(&str_val.data[..n]);
                rec.cert_tpm_model[n] = 0;
            } else if asn1_oid_equals(oid_val, &OID_TPM_VERSION) {
                let n = str_val.data.len().min(rec.cert_tpm_version.len() - 1);
                rec.cert_tpm_version[..n].copy_from_slice(&str_val.data[..n]);
                rec.cert_tpm_version[n] = 0;
            }
        }
    }
    true
}

/// Exact port of `cert_parse_basic_constraints` (SECTION 15).
pub fn cert_parse_basic_constraints(data: &[u8], rec: &mut EkRecord) -> bool {
    let mut p = 0;
    let Some((tag, seq)) = asn1_read_tlv(data, &mut p) else {
        return false;
    };
    if tag != ASN1_TAG_SEQUENCE {
        return false;
    }
    let mut sp = 0;
    if let Some((inner_tag, inner_val)) = asn1_read_tlv(seq.data, &mut sp) {
        if inner_tag == ASN1_TAG_BOOLEAN {
            rec.cert_basic_constraints_ca = !inner_val.data.is_empty() && inner_val.data[0] != 0;
            return true;
        }
    }
    rec.cert_basic_constraints_ca = false;
    true
}

/// Exact port of `cert_parse_eku` (SECTION 15).
pub fn cert_parse_eku(data: &[u8], rec: &mut EkRecord) -> bool {
    let mut p = 0;
    let Some((tag, seq)) = asn1_read_tlv(data, &mut p) else {
        return false;
    };
    if tag != ASN1_TAG_SEQUENCE {
        return false;
    }
    let mut sp = 0;
    while sp < seq.data.len() {
        let Some((oid_tag, oid_val)) = asn1_read_tlv(seq.data, &mut sp) else {
            return false;
        };
        if oid_tag != ASN1_TAG_OID {
            continue;
        }
        if asn1_oid_equals(oid_val, &OID_TCG_EKCERT) {
            rec.cert_eku_ekcert_ok = true;
        }
    }
    true
}

/// Exact port of `cert_validate_tcg_ek_profile` (SECTION 15).
pub fn cert_validate_tcg_ek_profile(rec: &mut EkRecord) -> NtStatus {
    if rec.cert_len == 0 || !rec.have_cert {
        return NtStatus::INVALID_PARAMETER;
    }
    let cert_len = (rec.cert_len as usize).min(rec.cert_der.len());
    let cert_copy = rec.cert_der[..cert_len].to_vec();

    let mut p = 0;
    let Some((tag, outer)) = asn1_read_tlv(&cert_copy, &mut p) else {
        return NtStatus::DATA_ERROR;
    };
    if tag != ASN1_TAG_SEQUENCE {
        return NtStatus::DATA_ERROR;
    }
    let mut tp = 0;
    let Some((tbs_tag, tbs)) = asn1_read_tlv(outer.data, &mut tp) else {
        return NtStatus::DATA_ERROR;
    };
    if tbs_tag != ASN1_TAG_SEQUENCE {
        return NtStatus::DATA_ERROR;
    }

    let mut fp = 0;
    let Some((mut inner_tag, mut inner_val)) = asn1_read_tlv(tbs.data, &mut fp) else {
        return NtStatus::DATA_ERROR;
    };
    // Optional [0] version
    if inner_tag == 0xA0 {
        let Some((t, v)) = asn1_read_tlv(tbs.data, &mut fp) else {
            return NtStatus::DATA_ERROR;
        };
        inner_tag = t;
        inner_val = v;
    }
    let _ = inner_tag;
    let slen = inner_val.data.len().min(rec.cert_serial.len());
    rec.cert_serial_len = slen as u32;
    rec.cert_serial[..slen].copy_from_slice(&inner_val.data[..slen]);

    // signature algorithm
    if asn1_read_tlv(tbs.data, &mut fp).is_none() {
        return NtStatus::DATA_ERROR;
    }
    // issuer DN -> SHA-256
    let Some((_, issuer)) = asn1_read_tlv(tbs.data, &mut fp) else {
        return NtStatus::DATA_ERROR;
    };
    let _ = bcrypt_sha256_block(issuer.data, &mut rec.cert_issuer_hash);

    // validity
    if asn1_read_tlv(tbs.data, &mut fp).is_none() {
        return NtStatus::DATA_ERROR;
    }
    // subject DN -> SHA-256
    let Some((_, subject)) = asn1_read_tlv(tbs.data, &mut fp) else {
        return NtStatus::DATA_ERROR;
    };
    let _ = bcrypt_sha256_block(subject.data, &mut rec.cert_subject_hash);

    // subjectPublicKeyInfo
    if asn1_read_tlv(tbs.data, &mut fp).is_none() {
        return NtStatus::DATA_ERROR;
    }

    // Extensions ([3] EXPLICIT SEQUENCE OF Extension)
    while fp < tbs.data.len() {
        let Some((ext_tag, ext_val)) = asn1_read_tlv(tbs.data, &mut fp) else {
            return NtStatus::DATA_ERROR;
        };
        if ext_tag != 0xA3 {
            continue;
        }
        let mut ep = 0;
        let Some((_, seq_val)) = asn1_read_tlv(ext_val.data, &mut ep) else {
            continue;
        };
        let mut sp = 0;
        while sp < seq_val.data.len() {
            let Some((ext_seq_tag, ext_seq)) = asn1_read_tlv(seq_val.data, &mut sp) else {
                return NtStatus::DATA_ERROR;
            };
            if ext_seq_tag != ASN1_TAG_SEQUENCE {
                continue;
            }
            let mut xp = 0;
            let Some((oid_tag, oid_val)) = asn1_read_tlv(ext_seq.data, &mut xp) else {
                continue;
            };
            if oid_tag != ASN1_TAG_OID {
                continue;
            }
            let Some((mut next_tag, mut next_val)) = asn1_read_tlv(ext_seq.data, &mut xp) else {
                return NtStatus::DATA_ERROR;
            };
            if next_tag == ASN1_TAG_BOOLEAN {
                if asn1_oid_equals(oid_val, &OID_SAN) {
                    rec.cert_subjectalt_critical =
                        !next_val.data.is_empty() && next_val.data[0] != 0;
                }
                let Some((t, v)) = asn1_read_tlv(ext_seq.data, &mut xp) else {
                    return NtStatus::DATA_ERROR;
                };
                next_tag = t;
                next_val = v;
            }
            if next_tag != ASN1_TAG_OCTET_STRING {
                continue;
            }
            if asn1_oid_equals(oid_val, &OID_BASIC_CONSTRAINTS) {
                cert_parse_basic_constraints(next_val.data, rec);
            } else if asn1_oid_equals(oid_val, &OID_SAN) {
                cert_parse_san_inner(next_val.data, rec);
            } else if asn1_oid_equals(oid_val, &OID_EXT_KEY_USAGE) {
                cert_parse_eku(next_val.data, rec);
            }
        }
    }

    if rec.cert_basic_constraints_ca || !rec.cert_eku_ekcert_ok {
        return NtStatus::INVALID_PARAMETER_MIX;
    }
    rec.cert_parsed_ok = true;
    NtStatus::SUCCESS
}

/// Exact port of `extract_ek_certificate` (SECTION 16): `NV_ReadPublic` +
/// chunked `NV_Read` loop into `rec.cert_der`.
pub fn extract_ek_certificate(
    transport: &mut impl TpmTransport,
    rec: &mut EkRecord,
    auth_handle: u32,
    nv_index: u32,
) -> NtStatus {
    let mut cmd = [0u8; 64];
    let cmd_len = match tpm2_build_nv_read_public(nv_index, &mut cmd) {
        Ok(n) => n,
        Err(s) => return s,
    };
    let mut rsp = [0u8; 1280];
    let (s, used) = transport.submit(&cmd[..cmd_len], &mut rsp);
    let used = used as usize;
    if !s.is_ok() || used < TPM2_HEADER_SIZE + 16 {
        rec.reason = TpmReason::NvReadCertFailed;
        return if s.is_ok() {
            NtStatus::INVALID_BUFFER_SIZE
        } else {
            s
        };
    }
    let rc = peek_be32(&rsp, 6);
    if rc != TPM_RC_SUCCESS {
        rec.reason = if rc == TPM_RC_NV_NOT_AVAILABLE {
            TpmReason::NvNotAvailable
        } else {
            TpmReason::NvReadCertFailed
        };
        rec.last_tpm_rc = rc;
        return NtStatus::DEVICE_DATA_ERROR;
    }
    let _ = update_wire_digest(rec, &rsp[..used]);

    let auth_policy_off = TPM2_HEADER_SIZE + 2 + 4 + 2 + 4;
    if used < auth_policy_off + 2 {
        rec.reason = TpmReason::NvReadCertFailed;
        return NtStatus::INVALID_BUFFER_SIZE;
    }
    let auth_policy_size = usize::from(peek_be16(&rsp, auth_policy_off));
    let data_size_off = auth_policy_off + 2 + auth_policy_size;
    if used < data_size_off + 2 {
        rec.reason = TpmReason::NvReadCertFailed;
        return NtStatus::INVALID_BUFFER_SIZE;
    }
    let data_size = usize::from(peek_be16(&rsp, data_size_off));
    if data_size == 0 || data_size > TPM_EK_CERT_MAX {
        rec.reason = TpmReason::NvReadCertFailed;
        return NtStatus::INVALID_BUFFER_SIZE;
    }

    let slice = (nv_buffer_max(transport, rec) as usize).min(512);
    let mut offset = 0usize;
    while offset < data_size {
        let chunk = (data_size - offset).min(slice);
        let mut nvr_cmd = [0u8; 64];
        let nvr_cmd_len = match tpm2_build_nv_read(
            auth_handle,
            nv_index,
            chunk as u16,
            offset as u16,
            &mut nvr_cmd,
        ) {
            Ok(n) => n,
            Err(s) => return s,
        };
        let mut nvr_rsp = [0u8; 1280];
        let (s, nvr_used) = transport.submit(&nvr_cmd[..nvr_cmd_len], &mut nvr_rsp);
        let nvr_used = nvr_used as usize;
        if !s.is_ok() || nvr_used < TPM2_HEADER_SIZE + 6 {
            rec.reason = TpmReason::NvReadCertFailed;
            return if s.is_ok() {
                NtStatus::INVALID_BUFFER_SIZE
            } else {
                s
            };
        }
        let _ = update_wire_digest(rec, &nvr_rsp[..nvr_used]);
        let nvr_rc = peek_be32(&nvr_rsp, 6);
        if nvr_rc != TPM_RC_SUCCESS {
            rec.last_tpm_rc = nvr_rc;
            rec.reason = TpmReason::NvReadCertFailed;
            return NtStatus::DEVICE_DATA_ERROR;
        }
        let read_size = usize::from(peek_be16(&nvr_rsp, TPM2_HEADER_SIZE + 4));
        if read_size == 0 || offset + read_size > data_size {
            rec.reason = TpmReason::NvReadCertFailed;
            return NtStatus::INVALID_BUFFER_SIZE;
        }
        rec.cert_der[offset..offset + read_size]
            .copy_from_slice(&nvr_rsp[TPM2_HEADER_SIZE + 6..TPM2_HEADER_SIZE + 6 + read_size]);
        offset += read_size;
    }
    rec.cert_len = data_size as u32;
    rec.have_cert = true;
    NtStatus::SUCCESS
}

/// Parsed `TPM2_Certify` output (SECTION 50).
#[derive(Clone, Debug)]
pub struct TpmCertifyResult {
    /// Raw `TPMS_ATTEST` blob.
    pub attest_blob: Vec<u8>,
    /// Certified object's `qualifiedName`.
    pub qualified_name: Vec<u8>,
    /// Caller nonce (`extraData`).
    pub extra_data: Vec<u8>,
    /// Certified object's `name`.
    pub name: Vec<u8>,
    /// Signature algorithm (`TPM_ALG_RSASSA` / `RSAPSS` / `ECDSA`).
    pub signature_alg: u16,
    /// Signature hash algorithm.
    pub signature_hash_alg: u16,
    /// Raw signature bytes (as returned on the wire after `alg` + `hash`).
    pub signature_wire: Vec<u8>,
}

/// Exact port of `tpm2_parse_certify_response` (SECTION 50).
pub fn tpm2_parse_certify_response(rsp: &[u8]) -> Result<TpmCertifyResult, NtStatus> {
    if rsp.len() < 14 {
        return Err(NtStatus::INVALID_BUFFER_SIZE);
    }
    if peek_be32(rsp, 6) != TPM_RC_SUCCESS {
        return Err(NtStatus::DEVICE_DATA_ERROR);
    }
    let mut p = 14usize; // header(10) + paramSize(4)
    if p + 2 > rsp.len() {
        return Err(NtStatus::INVALID_BUFFER_SIZE);
    }
    let attest_size = usize::from(peek_be16(rsp, p));
    p += 2;
    if attest_size == 0 || p + attest_size > rsp.len() {
        return Err(NtStatus::INVALID_BUFFER_SIZE);
    }
    let attest = &rsp[p..p + attest_size];
    p += attest_size;

    let mut a = 0usize;
    if a + 8 > attest.len() {
        return Err(NtStatus::INVALID_BUFFER_SIZE);
    }
    if peek_be32(attest, a) != TPM_GENERATED_VALUE {
        return Err(NtStatus::DATA_ERROR);
    }
    a += 4;
    if peek_be16(attest, a) != TPM_ST_ATTEST_CERTIFY {
        return Err(NtStatus::DATA_ERROR);
    }
    a += 2;
    let qname_len = usize::from(peek_be16(attest, a));
    a += 2;
    if a + qname_len + 2 > attest.len() {
        return Err(NtStatus::INVALID_BUFFER_SIZE);
    }
    let qualified_name = attest[a..a + qname_len].to_vec();
    a += qname_len;

    let ed_len = usize::from(peek_be16(attest, a));
    a += 2;
    if a + ed_len + 17 + 8 + 2 > attest.len() {
        return Err(NtStatus::INVALID_BUFFER_SIZE);
    }
    let extra_data = attest[a..a + ed_len].to_vec();
    a += ed_len + 17 + 8; // clockInfo(17) + firmwareVersion(8)

    let name_len = usize::from(peek_be16(attest, a));
    a += 2;
    if a + name_len > attest.len() {
        return Err(NtStatus::INVALID_BUFFER_SIZE);
    }
    let name = attest[a..a + name_len].to_vec();

    if p + 4 > rsp.len() {
        return Err(NtStatus::INVALID_BUFFER_SIZE);
    }
    let signature_alg = peek_be16(rsp, p);
    let signature_hash_alg = peek_be16(rsp, p + 2);
    let sig_start = p;
    p += 4;
    match signature_alg {
        TPM_ALG_RSASSA | TPM_ALG_RSAPSS => {
            if p + 2 > rsp.len() {
                return Err(NtStatus::INVALID_BUFFER_SIZE);
            }
            let slen = usize::from(peek_be16(rsp, p));
            p += 2;
            if p + slen > rsp.len() {
                return Err(NtStatus::INVALID_BUFFER_SIZE);
            }
            p += slen;
        }
        TPM_ALG_ECDSA => {
            if p + 2 > rsp.len() {
                return Err(NtStatus::INVALID_BUFFER_SIZE);
            }
            let r_len = usize::from(peek_be16(rsp, p));
            p += 2;
            if p + r_len + 2 > rsp.len() {
                return Err(NtStatus::INVALID_BUFFER_SIZE);
            }
            p += r_len;
            let s_len = usize::from(peek_be16(rsp, p));
            p += 2;
            if p + s_len > rsp.len() {
                return Err(NtStatus::INVALID_BUFFER_SIZE);
            }
            p += s_len;
        }
        _ => return Err(NtStatus::DATA_ERROR),
    }

    Ok(TpmCertifyResult {
        attest_blob: attest.to_vec(),
        qualified_name,
        extra_data,
        name,
        signature_alg,
        signature_hash_alg,
        signature_wire: rsp[sig_start..p].to_vec(),
    })
}

/// Exact port of `vgk_root_is_pinned_microsoft` (SECTION 51).
#[must_use]
pub fn vgk_root_is_pinned_microsoft(root_der: &[u8]) -> bool {
    let mut thumbs = [[0u8; 20]; PINNED_MICROSOFT_ROOTS.len()];
    for (dst, root) in thumbs.iter_mut().zip(PINNED_MICROSOFT_ROOTS.iter()) {
        *dst = root.sha1_thumb;
    }
    root_matches_any_sha1(root_der, &thumbs)
}

fn root_matches_any_sha1(root_der: &[u8], thumbs: &[[u8; 20]]) -> bool {
    if root_der.is_empty() {
        return false;
    }
    let mut thumb = [0u8; 20];
    if !bcrypt_sha1_block(root_der, &mut thumb).is_ok() {
        return false;
    }
    thumbs.contains(&thumb)
}

/// `EFI_CERT_TYPE_PKCS7_GUID` (`{4AAFD29D-68DF-49EE-8AA9-347D375665A7}`).
pub const EFI_CERT_TYPE_PKCS7_GUID: [u8; 16] = [
    0x9D, 0xD2, 0xAF, 0x4A, 0xDF, 0x68, 0xEE, 0x49, 0x8A, 0xA9, 0x34, 0x7D, 0x37, 0x56, 0x65, 0xA7,
];

/// PKCS#7 `signedData` OID (`1.2.840.113549.1.7.2`).
pub const PKCS7_SIGNED_DATA_OID: [u8; 9] = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02];

/// Byte size of `EFI_TIME` (16 bytes).
const EFI_TIME_SIZE: usize = 16;
/// Byte size of `WIN_CERTIFICATE_UEFI_GUID` header (`dwLength` + `wRevision` +
/// `wCertificateType` + `CertType` GUID = 24 bytes).
const WIN_CERT_UEFI_GUID_SIZE: usize = 24;
/// Byte size of `EFI_VARIABLE_AUTHENTICATION_2` header (40 bytes).
const EFI_VAR_AUTH2_SIZE: usize = EFI_TIME_SIZE + WIN_CERT_UEFI_GUID_SIZE;

/// Parsed view over an `EFI_VARIABLE_AUTHENTICATION_2` variable payload
/// (SECTION 92 `VGK_AUTHORITY_VIEW`).
#[derive(Clone, Copy, Debug)]
pub struct VgkAuthorityView<'a> {
    /// Raw 16-byte `EFI_TIME` timestamp.
    pub timestamp: [u8; EFI_TIME_SIZE],
    /// Whether `timestamp` was populated.
    pub timestamp_present: bool,
    /// `WIN_CERTIFICATE.wRevision` (little-endian).
    pub w_revision: u16,
    /// True when `CertType` equals [`EFI_CERT_TYPE_PKCS7_GUID`].
    pub cert_type_match_pkcs7: bool,
    /// Slice covering the embedded PKCS#7 `ContentInfo` bytes.
    pub pkcs7_body: &'a [u8],
}

/// Exact port of `vgk_uefi_authority_parse` (SECTION 92).
pub fn vgk_uefi_authority_parse(var_payload: &[u8]) -> Result<VgkAuthorityView<'_>, NtStatus> {
    if var_payload.len() < EFI_VAR_AUTH2_SIZE {
        return Err(NtStatus::INVALID_BUFFER_SIZE);
    }
    let mut timestamp = [0u8; EFI_TIME_SIZE];
    timestamp.copy_from_slice(&var_payload[..EFI_TIME_SIZE]);
    let auth = &var_payload[EFI_TIME_SIZE..EFI_VAR_AUTH2_SIZE];
    let dw_length = u32::from_le_bytes([auth[0], auth[1], auth[2], auth[3]]) as usize;
    let w_revision = u16::from_le_bytes([auth[4], auth[5]]);
    let cert_type = &auth[8..24];
    let cert_type_match_pkcs7 = cert_type == EFI_CERT_TYPE_PKCS7_GUID;

    if dw_length < WIN_CERT_UEFI_GUID_SIZE {
        return Err(NtStatus::DATA_ERROR);
    }
    let pkcs7_size = dw_length - WIN_CERT_UEFI_GUID_SIZE;
    if pkcs7_size > var_payload.len() - EFI_VAR_AUTH2_SIZE {
        return Err(NtStatus::INVALID_BUFFER_SIZE);
    }
    Ok(VgkAuthorityView {
        timestamp,
        timestamp_present: true,
        w_revision,
        cert_type_match_pkcs7,
        pkcs7_body: &var_payload[EFI_VAR_AUTH2_SIZE..EFI_VAR_AUTH2_SIZE + pkcs7_size],
    })
}

/// Core PKCS#7 `SignedData` certificate-set walker shared by
/// [`vgk_uefi_authority_chain_to_microsoft`] and tests with custom root pins.
#[must_use]
pub fn vgk_uefi_authority_chain_to_roots(pkcs7: &[u8], pinned_sha1_roots: &[[u8; 20]]) -> NtStatus {
    if pkcs7.len() < 16 {
        return NtStatus::INVALID_PARAMETER;
    }
    let mut p = 0;
    let Some((outer_tag, outer)) = asn1_read_tlv(pkcs7, &mut p) else {
        return NtStatus::DATA_ERROR;
    };
    if outer_tag != ASN1_TAG_SEQUENCE {
        return NtStatus::DATA_ERROR;
    }

    let mut op = 0;
    let Some((oid_tag, oid)) = asn1_read_tlv(outer.data, &mut op) else {
        return NtStatus::DATA_ERROR;
    };
    if oid_tag != ASN1_TAG_OID || !asn1_oid_equals(oid, &PKCS7_SIGNED_DATA_OID) {
        return NtStatus::DATA_ERROR;
    }

    let Some((ci_tag, content_info)) = asn1_read_tlv(outer.data, &mut op) else {
        return NtStatus::DATA_ERROR;
    };
    if ci_tag != 0xA0 {
        return NtStatus::DATA_ERROR;
    }

    let mut sp = 0;
    let Some((sd_tag, signed_data)) = asn1_read_tlv(content_info.data, &mut sp) else {
        return NtStatus::DATA_ERROR;
    };
    if sd_tag != ASN1_TAG_SEQUENCE {
        return NtStatus::DATA_ERROR;
    }

    let mut dp = 0;
    for _step in 0..4 {
        if dp >= signed_data.data.len() {
            break;
        }
        let Some((n_tag, n_val)) = asn1_read_tlv(signed_data.data, &mut dp) else {
            break;
        };
        if n_tag == 0xA0 {
            let mut cp = 0;
            while cp < n_val.data.len() {
                let cert_start = cp;
                let Some((cert_tag, _cert_val)) = asn1_read_tlv(n_val.data, &mut cp) else {
                    break;
                };
                if cert_tag == ASN1_TAG_SEQUENCE
                    && root_matches_any_sha1(&n_val.data[cert_start..cp], pinned_sha1_roots)
                {
                    return NtStatus::SUCCESS;
                }
            }
        }
    }
    NtStatus::INVALID_SIGNATURE
}

/// Exact port of `vgk_uefi_authority_chain_to_microsoft` (SECTION 92).
#[must_use]
pub fn vgk_uefi_authority_chain_to_microsoft(pkcs7: &[u8]) -> NtStatus {
    let mut thumbs = [[0u8; 20]; PINNED_MICROSOFT_ROOTS.len()];
    for (dst, root) in thumbs.iter_mut().zip(PINNED_MICROSOFT_ROOTS.iter()) {
        *dst = root.sha1_thumb;
    }
    vgk_uefi_authority_chain_to_roots(pkcs7, &thumbs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::foundation::ASN1_TAG_INTEGER;

    fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(6 + content.len());
        out.push(tag);
        let len = content.len();
        if let Ok(short) = u8::try_from(len) {
            if short < 0x80 {
                out.push(short);
            } else {
                out.push(0x81);
                out.push(short);
            }
        } else if let Ok(med) = u16::try_from(len) {
            out.push(0x82);
            out.extend_from_slice(&med.to_be_bytes());
        } else {
            let long = u32::try_from(len).expect("DER length fits in u32");
            out.push(0x84);
            out.extend_from_slice(&long.to_be_bytes());
        }
        out.extend_from_slice(content);
        out
    }

    fn build_pkcs7_signed_data(oid: &[u8], embedded_certs: &[&[u8]]) -> Vec<u8> {
        let mut certs_body = Vec::new();
        for cert in embedded_certs {
            certs_body.extend_from_slice(cert);
        }
        let mut sd_body = Vec::new();
        sd_body.extend_from_slice(&der_tlv(ASN1_TAG_INTEGER, &[0x01]));
        sd_body.extend_from_slice(&der_tlv(ASN1_TAG_SET, &[]));
        sd_body.extend_from_slice(&der_tlv(ASN1_TAG_SEQUENCE, &[]));
        sd_body.extend_from_slice(&der_tlv(0xA0, &certs_body));
        let signed_data = der_tlv(ASN1_TAG_SEQUENCE, &sd_body);

        let mut outer = der_tlv(ASN1_TAG_OID, oid);
        outer.extend_from_slice(&der_tlv(0xA0, &signed_data));
        der_tlv(ASN1_TAG_SEQUENCE, &outer)
    }

    fn build_efi_var_auth2(cert_type_guid: [u8; 16], pkcs7: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(EFI_VAR_AUTH2_SIZE + pkcs7.len());
        out.extend_from_slice(&[0xEA, 0x07, 12, 31, 14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        let dw_length =
            u32::try_from(WIN_CERT_UEFI_GUID_SIZE + pkcs7.len()).expect("dwLength fits u32");
        out.extend_from_slice(&dw_length.to_le_bytes());
        out.extend_from_slice(&0x0200_u16.to_le_bytes());
        out.extend_from_slice(&0x0EF1_u16.to_le_bytes());
        out.extend_from_slice(&cert_type_guid);
        out.extend_from_slice(pkcs7);
        out
    }

    #[test]
    #[ignore = "requires local C:\\ek_cert.cer (override via EK_CERT_PATH / EK_INTERMEDIATE_PATH)"]
    fn ek_cert_wrapped_in_pkcs7_chains_to_pinned_root() {
        let path = std::env::var("EK_CERT_PATH").unwrap_or_else(|_| r"C:\ek_cert.cer".to_string());
        let ek_cert = std::fs::read(&path).unwrap_or_else(|e| panic!("failed to read {path}: {e}"));

        let mut leaf_thumb = [0u8; 20];
        assert_eq!(
            bcrypt_sha1_block(&ek_cert, &mut leaf_thumb),
            NtStatus::SUCCESS
        );

        // Raw X.509 DER is not a PKCS#7 ContentInfo, so the chain walker rejects it.
        assert_eq!(
            vgk_uefi_authority_chain_to_roots(&ek_cert, &[leaf_thumb]),
            NtStatus::DATA_ERROR
        );

        let mut certs: Vec<&[u8]> = vec![&ek_cert];
        let intermediate_bytes = match std::env::var("EK_INTERMEDIATE_PATH") {
            Ok(p) => Some(std::fs::read(&p).unwrap_or_else(|e| panic!("failed to read {p}: {e}"))),
            Err(_) => std::fs::read(r"C:\ek_intermediate.cer").ok(),
        };
        let intermediate_thumb = intermediate_bytes.as_deref().map(|der| {
            let mut t = [0u8; 20];
            assert_eq!(bcrypt_sha1_block(der, &mut t), NtStatus::SUCCESS);
            t
        });
        if let Some(der) = intermediate_bytes.as_deref() {
            certs.push(der);
        }

        let pkcs7 = build_pkcs7_signed_data(&PKCS7_SIGNED_DATA_OID, &certs);
        let auth_var = build_efi_var_auth2(EFI_CERT_TYPE_PKCS7_GUID, &pkcs7);
        let view = vgk_uefi_authority_parse(&auth_var).expect("parse EFI_VAR_AUTH2");
        assert!(view.cert_type_match_pkcs7);
        assert_eq!(view.pkcs7_body, pkcs7.as_slice());

        // Neither the AMD EK leaf nor the AMD intermediate is pinned as a Microsoft
        // root.
        assert_eq!(
            vgk_uefi_authority_chain_to_microsoft(view.pkcs7_body),
            NtStatus::INVALID_SIGNATURE
        );

        // Matches when the leaf's SHA-1 thumbprint is pinned.
        assert_eq!(
            vgk_uefi_authority_chain_to_roots(view.pkcs7_body, &[leaf_thumb]),
            NtStatus::SUCCESS
        );

        // Matches when the intermediate's SHA-1 thumbprint is pinned, and rejects an
        // unknown pin.
        if let Some(inter_thumb) = intermediate_thumb {
            assert_eq!(
                vgk_uefi_authority_chain_to_roots(view.pkcs7_body, &[inter_thumb]),
                NtStatus::SUCCESS
            );
            assert_eq!(
                vgk_uefi_authority_chain_to_roots(view.pkcs7_body, &[[0xFF; 20]]),
                NtStatus::INVALID_SIGNATURE
            );
        }
    }
}
