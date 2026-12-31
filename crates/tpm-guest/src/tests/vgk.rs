//! Integration tests driving the `vtpm` engine (`tpm-guest` reference TPM 2.0
//! and Intel IPP cryptography) through the 1:1 ported Vanguard TPM/UEFI/X.509
//! routines in `vgk-platform-security-rs`.
//!
//! Every test connects [`Tpm`] via [`VtpmTransport`] (`TpmTransport`) and
//! exercises the exact command builders, response parsers, ASN.1 DER X.509
//! EK-profile validator, PCR/Policy/Quote crypto checks, EK/AK
//! `MakeCredential`/`ActivateCredential`/`Certify` flows, and VAN68 severity
//! classification branches.

use std::vec::Vec;

use vgk_platform_security::{
    cert::{
        EFI_CERT_TYPE_PKCS7_GUID, PKCS7_SIGNED_DATA_OID, cert_validate_tcg_ek_profile,
        extract_ek_certificate, tpm2_parse_certify_response, vgk_root_is_pinned_microsoft,
        vgk_uefi_authority_chain_to_microsoft, vgk_uefi_authority_chain_to_roots,
        vgk_uefi_authority_parse,
    },
    foundation::{
        ASN1_TAG_BOOLEAN, ASN1_TAG_INTEGER, ASN1_TAG_OCTET_STRING, ASN1_TAG_OID, ASN1_TAG_SEQUENCE,
        ASN1_TAG_SET, Band, EK_HANDLE_ORDER, EkCache, EkRecord, MANUF_AMD, MANUFACTURER_TABLE,
        OID_BASIC_CONSTRAINTS, OID_EXT_KEY_USAGE, OID_SAN, OID_TCG_EKCERT, OID_TPM_MANUFACTURER,
        OID_TPM_MODEL, OID_TPM_VERSION, TPM_ALG_AES, TPM_ALG_ECC, TPM_ALG_ECDSA, TPM_ALG_NULL,
        TPM_ALG_RSA, TPM_ALG_SHA1, TPM_ALG_SHA256, TPM_CAP_PCRS, TPM_CC_GET_CAPABILITY,
        TPM_CC_GET_RANDOM, TPM_CC_NV_READ_PUBLIC, TPM_ECC_NIST_P256, TPM_EK_HANDLE_RSA2048,
        TPM_GENERATED_VALUE, TPM_NV_INDEX_ECC_P256_EKCERT, TPM_NV_INDEX_RSA2048_EKCERT,
        TPM_NV_SLICE_MAX, TPM_PCR_BITLOCKER, TPM_PCR_BOOT_AUTHORITY, TPM_PCR_SECUREBOOT_POLICY,
        TPM_PT_VENDOR_STRING_1, TPM_PT_VENDOR_TPM_TYPE, TPM_RC_SUCCESS, TPM_RH_ENDORSEMENT,
        TPM_RS_PW, TPM_SE_HMAC, TPM_SE_POLICY, TPM_ST_ATTEST_QUOTE, TPM_ST_NO_SESSIONS,
        TPM_ST_SESSIONS, TPM_TYPE_AMD_PSP_FTPM, TpmReason, Van68SubCause,
    },
    platform::{TpmTransport, canary_cells, update_wire_digest},
    severity::{
        classify_band, ek_read_public_wrapped, reason_to_wire_code, van68_emit_orchestrator,
    },
    sha::{bcrypt_sha1_block, bcrypt_sha256_block},
    status::NtStatus,
    tpm_core::{
        nv_buffer_max, pcr0_pattern_emulator_hint, peek_be32, tpm_firmware_facts, tpm_get_property,
        tpm2_build_activate_credential, tpm2_build_certify, tpm2_build_flush_context,
        tpm2_build_policy_pcr, tpm2_build_quote, tpm2_build_self_test,
        tpm2_build_start_auth_session, tpm2_read_pcr_sha256,
    },
};

use super::support;
use crate::host::{Command, Reader, Tpm, algorithm, each_generation, handle};

/// TCG command codes not shipped or differing in `foundation.rs`.
const TCG_CC_EVICT_CONTROL: u32 = 0x0000_0120;
const TCG_CC_NV_DEFINE_SPACE: u32 = 0x0000_012A;
const TCG_CC_NV_WRITE: u32 = 0x0000_0137;
const TCG_CC_MAKE_CREDENTIAL: u32 = 0x0000_0168;
const TCG_CC_PCR_EXTEND: u32 = 0x0000_0182;

/// Adapter exposing [`Tpm`] as a
/// `vgk_platform_security::platform::TpmTransport`.
struct VtpmTransport<'a>(&'a mut Tpm);

impl TpmTransport for VtpmTransport<'_> {
    fn submit(&mut self, cmd: &[u8], rsp: &mut [u8]) -> (NtStatus, u32) {
        let response = self.0.run(cmd);
        let raw = response.raw();
        if raw.len() > rsp.len() {
            return (NtStatus::BUFFER_TOO_SMALL, 0);
        }
        rsp[..raw.len()].copy_from_slice(raw);
        let len = u32::try_from(raw.len()).expect("TPM response fits u32");
        (NtStatus::SUCCESS, len)
    }
}

/// Submits raw `cmd` through `transport` and folds both request and response
/// bytes into `rec.wire_digest`.
fn submit(transport: &mut VtpmTransport<'_>, rec: &mut EkRecord, cmd: &[u8]) -> (u32, Vec<u8>) {
    assert!(update_wire_digest(rec, cmd).is_ok());
    let mut rsp = std::vec![0_u8; 4096];
    let (status, used) = transport.submit(cmd, &mut rsp);
    assert!(status.is_ok(), "vTPM transport submit failed: {status:?}");
    let used = usize::try_from(used).expect("response length");
    rsp.truncate(used);
    assert!(update_wire_digest(rec, &rsp).is_ok());
    (peek_be32(&rsp, 6), rsp)
}

/// Builds a 3-byte PCR selection bitmask for `indices` (`0..24`).
fn pcr_mask(indices: &[u32]) -> [u8; 3] {
    let mut mask = [0_u8; 3];
    for &pcr in indices {
        let byte = usize::try_from(pcr / 8).expect("pcr byte index");
        mask[byte] |= 1_u8 << (pcr % 8);
    }
    mask
}

/// Builds a `TPM2_CreatePrimary` command for a restricted ECC P-256 signing
/// key (AK-like) in `hierarchy`.
fn build_create_primary_ak(hierarchy: u32) -> Vec<u8> {
    let attrs: u32 = support::attributes::FIXED
        | support::attributes::SENSITIVE_DATA_ORIGIN
        | support::attributes::USER_WITH_AUTH
        | 0x0001_0000 // restricted
        | support::attributes::SIGN;

    let mut pub_body = Vec::new();
    pub_body.extend_from_slice(&TPM_ALG_ECC.to_be_bytes());
    pub_body.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
    pub_body.extend_from_slice(&attrs.to_be_bytes());
    pub_body.extend_from_slice(&0_u16.to_be_bytes()); // authPolicy
    pub_body.extend_from_slice(&TPM_ALG_NULL.to_be_bytes()); // symmetric
    pub_body.extend_from_slice(&TPM_ALG_ECDSA.to_be_bytes()); // scheme
    pub_body.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes()); // scheme hash
    pub_body.extend_from_slice(&TPM_ECC_NIST_P256.to_be_bytes()); // curve
    pub_body.extend_from_slice(&TPM_ALG_NULL.to_be_bytes()); // kdf
    pub_body.extend_from_slice(&0_u16.to_be_bytes()); // unique.x
    pub_body.extend_from_slice(&0_u16.to_be_bytes()); // unique.y

    let mut sensitive = Vec::new();
    sensitive.extend_from_slice(&0_u16.to_be_bytes()); // userAuth
    sensitive.extend_from_slice(&0_u16.to_be_bytes()); // data

    Command::new(TPM_ST_SESSIONS, support::code::CREATE_PRIMARY)
        .u32(hierarchy)
        .password_session()
        .sized(&sensitive)
        .sized(&pub_body)
        .sized(&[])
        .u32(0)
        .build()
}

/// Builds a `TPM2_CreatePrimary` command for a standard RSA-2048 storage /
/// Endorsement Key (`restricted | decrypt`, AES-128-CFB symmetric, 2048-bit).
fn build_create_primary_rsa_ek() -> Vec<u8> {
    let attrs: u32 = support::attributes::FIXED
        | support::attributes::SENSITIVE_DATA_ORIGIN
        | support::attributes::USER_WITH_AUTH
        | 0x0001_0000 // restricted
        | support::attributes::DECRYPT;

    let mut pub_body = Vec::new();
    pub_body.extend_from_slice(&TPM_ALG_RSA.to_be_bytes());
    pub_body.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
    pub_body.extend_from_slice(&attrs.to_be_bytes());
    pub_body.extend_from_slice(&0_u16.to_be_bytes()); // authPolicy
    pub_body.extend_from_slice(&TPM_ALG_AES.to_be_bytes());
    pub_body.extend_from_slice(&128_u16.to_be_bytes());
    pub_body.extend_from_slice(&algorithm::CFB.to_be_bytes());
    pub_body.extend_from_slice(&TPM_ALG_NULL.to_be_bytes());
    pub_body.extend_from_slice(&2048_u16.to_be_bytes());
    pub_body.extend_from_slice(&0_u32.to_be_bytes());
    pub_body.extend_from_slice(&0_u16.to_be_bytes());

    let mut sensitive = Vec::new();
    sensitive.extend_from_slice(&0_u16.to_be_bytes());
    sensitive.extend_from_slice(&0_u16.to_be_bytes());

    Command::new(TPM_ST_SESSIONS, support::code::CREATE_PRIMARY)
        .u32(TPM_RH_ENDORSEMENT)
        .password_session()
        .sized(&sensitive)
        .sized(&pub_body)
        .sized(&[])
        .u32(0)
        .build()
}

/// Encodes one ASN.1 DER TLV (`tag`, definite length, `value`).
fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len() + 4);
    out.push(tag);
    if value.len() < 0x80 {
        out.push(u8::try_from(value.len()).expect("short DER length"));
    } else if value.len() <= 0xFF {
        out.push(0x81);
        out.push(u8::try_from(value.len()).expect("1-byte DER length"));
    } else {
        out.push(0x82);
        let len = u16::try_from(value.len()).expect("2-byte DER length");
        out.extend_from_slice(&len.to_be_bytes());
    }
    out.extend_from_slice(value);
    out
}

/// Builds a structurally valid X.509 v3 DER EK certificate matching the exact
/// TBS field layout walked by `cert_validate_tcg_ek_profile`.
fn build_x509_ek_cert_der(
    ca_flag: bool,
    include_ek_eku: bool,
    pad_for_multichunk: bool,
) -> Vec<u8> {
    let mut extensions = Vec::new();

    // BasicConstraints: SEQUENCE { BOOLEAN ca_flag }
    let bc_inner = if ca_flag {
        der_tlv(ASN1_TAG_SEQUENCE, &der_tlv(ASN1_TAG_BOOLEAN, &[0xFF]))
    } else {
        der_tlv(ASN1_TAG_SEQUENCE, &[])
    };
    let mut bc = der_tlv(ASN1_TAG_OID, &OID_BASIC_CONSTRAINTS);
    bc.extend_from_slice(&der_tlv(ASN1_TAG_OCTET_STRING, &bc_inner));
    extensions.extend_from_slice(&der_tlv(ASN1_TAG_SEQUENCE, &bc));

    // ExtendedKeyUsage containing OID_TCG_EKCERT when requested
    let eku_inner = if include_ek_eku {
        der_tlv(ASN1_TAG_SEQUENCE, &der_tlv(ASN1_TAG_OID, &OID_TCG_EKCERT))
    } else {
        der_tlv(ASN1_TAG_SEQUENCE, &[])
    };
    let mut eku = der_tlv(ASN1_TAG_OID, &OID_EXT_KEY_USAGE);
    eku.extend_from_slice(&der_tlv(ASN1_TAG_OCTET_STRING, &eku_inner));
    extensions.extend_from_slice(&der_tlv(ASN1_TAG_SEQUENCE, &eku));

    // SubjectAltName (critical = TRUE): [4] DirectoryName -> SEQUENCE OF SET OF
    // SEQUENCE { OID, UTF8String }
    let mut rdns = Vec::new();
    for (oid, text) in [
        (&OID_TPM_MANUFACTURER, b"AMD ".as_slice()),
        (&OID_TPM_MODEL, b"AMD PSP fTPM".as_slice()),
        (&OID_TPM_VERSION, b"3.94.2".as_slice()),
    ] {
        let mut atv = der_tlv(ASN1_TAG_OID, oid);
        atv.extend_from_slice(&der_tlv(0x0C, text));
        rdns.extend_from_slice(&der_tlv(ASN1_TAG_SET, &der_tlv(ASN1_TAG_SEQUENCE, &atv)));
    }
    let dir_name = der_tlv(0xA4, &der_tlv(ASN1_TAG_SEQUENCE, &rdns));
    let san_inner = der_tlv(ASN1_TAG_SEQUENCE, &dir_name);
    let mut san = der_tlv(ASN1_TAG_OID, &OID_SAN);
    san.extend_from_slice(&der_tlv(ASN1_TAG_BOOLEAN, &[0xFF])); // critical = TRUE
    san.extend_from_slice(&der_tlv(ASN1_TAG_OCTET_STRING, &san_inner));
    extensions.extend_from_slice(&der_tlv(ASN1_TAG_SEQUENCE, &san));

    let mut tbs_body = Vec::new();
    // [0] EXPLICIT version = v3 (2)
    tbs_body.extend_from_slice(&der_tlv(0xA0, &der_tlv(ASN1_TAG_INTEGER, &[0x02])));
    // serialNumber
    tbs_body.extend_from_slice(&der_tlv(ASN1_TAG_INTEGER, &[0x01, 0x23, 0x45, 0x67]));
    // signature algorithm
    tbs_body.extend_from_slice(&der_tlv(ASN1_TAG_SEQUENCE, &[]));
    // issuer DN
    tbs_body.extend_from_slice(&der_tlv(ASN1_TAG_SEQUENCE, b"AMD-EK-CA"));
    // validity
    tbs_body.extend_from_slice(&der_tlv(ASN1_TAG_SEQUENCE, &[]));
    // subject DN
    tbs_body.extend_from_slice(&der_tlv(ASN1_TAG_SEQUENCE, b"AMD-EK-SUBJ"));
    // subjectPublicKeyInfo
    tbs_body.extend_from_slice(&der_tlv(ASN1_TAG_SEQUENCE, &[]));
    // [3] EXPLICIT extensions
    tbs_body.extend_from_slice(&der_tlv(0xA3, &der_tlv(ASN1_TAG_SEQUENCE, &extensions)));

    let mut cert_body = der_tlv(ASN1_TAG_SEQUENCE, &tbs_body);
    // signatureAlgorithm + signatureValue (padded > TPM_NV_SLICE_MAX when testing
    // multi-chunk NV read)
    cert_body.extend_from_slice(&der_tlv(ASN1_TAG_SEQUENCE, &[]));
    let sig_len = if pad_for_multichunk { 1100 } else { 32 };
    cert_body.extend_from_slice(&der_tlv(0x03, &std::vec![0x55_u8; sig_len]));
    der_tlv(ASN1_TAG_SEQUENCE, &cert_body)
}

#[test]
fn self_test_and_get_random_succeed_and_feed_canary() {
    each_generation(|tpm| {
        let mut transport = VtpmTransport(tpm);
        let mut rec = EkRecord::default();
        let canary_before = canary_cells();

        let mut self_test = [0_u8; 16];
        let st_len = tpm2_build_self_test(true, &mut self_test).expect("build SelfTest");
        let (rc, _) = submit(&mut transport, &mut rec, &self_test[..st_len]);
        assert_eq!(rc, TPM_RC_SUCCESS, "TPM2_SelfTest(full=1) must succeed");

        let get_rand = Command::new(TPM_ST_NO_SESSIONS, TPM_CC_GET_RANDOM)
            .u16(32)
            .build();
        let (rc1, raw1) = submit(&mut transport, &mut rec, &get_rand);
        let (rc2, raw2) = submit(&mut transport, &mut rec, &get_rand);
        assert_eq!(rc1, TPM_RC_SUCCESS);
        assert_eq!(rc2, TPM_RC_SUCCESS);

        let r1 = Reader::new(&raw1[10..]).sized();
        let r2 = Reader::new(&raw2[10..]).sized();
        assert_eq!(r1.len(), 32);
        assert_eq!(r2.len(), 32);
        assert_ne!(r1, r2, "consecutive GetRandom calls must not repeat");
        assert_ne!(rec.wire_digest, [0_u8; 32]);
        assert_ne!(canary_cells(), canary_before);
    });
}

#[test]
fn capabilities_and_firmware_facts_match_amd_ftpm() {
    each_generation(|tpm| {
        let mut transport = VtpmTransport(tpm);
        let mut rec = EkRecord::default();

        assert_eq!(
            tpm_firmware_facts(&mut transport, &mut rec),
            NtStatus::SUCCESS
        );
        assert_eq!(&rec.manufacturer_id[..4], &MANUF_AMD.to_be_bytes());
        assert_eq!(rec.firmware_version_hi, 0x0003_005E);
        assert_eq!(rec.firmware_version_lo, 0x0002_0005);

        let vendor1 = tpm_get_property(&mut transport, &mut rec, TPM_PT_VENDOR_STRING_1)
            .expect("TPM_PT_VENDOR_STRING_1");
        let tpm_type = tpm_get_property(&mut transport, &mut rec, TPM_PT_VENDOR_TPM_TYPE)
            .expect("TPM_PT_VENDOR_TPM_TYPE");
        let nv_max = nv_buffer_max(&mut transport, &mut rec);

        assert_eq!(vendor1, MANUF_AMD);
        assert_eq!(tpm_type, TPM_TYPE_AMD_PSP_FTPM);
        assert!((64..=1024).contains(&nv_max));

        if let Some(entry) = MANUFACTURER_TABLE
            .iter()
            .find(|e| e.code == rec.manufacturer_id)
        {
            assert_eq!(
                entry.is_emulator, 0,
                "AMD fTPM must not match emulator table"
            );
        }
    });
}

#[test]
fn pcr_banks_and_pcr0_emulator_hint_branches() {
    each_generation(|tpm| {
        let mut transport = VtpmTransport(tpm);
        let mut rec = EkRecord::default();

        let cap_pcrs = Command::new(TPM_ST_NO_SESSIONS, TPM_CC_GET_CAPABILITY)
            .u32(TPM_CAP_PCRS)
            .u32(0)
            .u32(8)
            .build();
        let (rc, raw) = submit(&mut transport, &mut rec, &cap_pcrs);
        assert_eq!(rc, TPM_RC_SUCCESS);
        let mut reader = Reader::new(&raw[10..]);
        let _more = reader.u8();
        assert_eq!(reader.u32(), TPM_CAP_PCRS);
        assert!(reader.u32() >= 1);

        for pcr in [
            0,
            TPM_PCR_SECUREBOOT_POLICY,
            TPM_PCR_BITLOCKER,
            TPM_PCR_BOOT_AUTHORITY,
        ] {
            let mut digest = [0_u8; 32];
            assert_eq!(
                tpm2_read_pcr_sha256(&mut transport, pcr, &mut digest),
                NtStatus::SUCCESS
            );
        }

        // Fresh TPM has all-zero PCR0 -> pcr0_pattern_emulator_hint flags it.
        assert!(pcr0_pattern_emulator_hint(&mut transport, &mut rec));
        assert!(rec.emulator_detected);

        // Extending PCR0 with a real firmware measurement clears the hint.
        let mut fw_hash = [0_u8; 32];
        assert!(bcrypt_sha256_block(b"UEFI-S-CRTM-VERSION-1.0", &mut fw_hash).is_ok());
        let extend0 = Command::new(TPM_ST_SESSIONS, TCG_CC_PCR_EXTEND)
            .u32(0)
            .password_session()
            .u32(1)
            .u16(TPM_ALG_SHA256)
            .bytes(&fw_hash)
            .build();
        assert_eq!(submit(&mut transport, &mut rec, &extend0).0, TPM_RC_SUCCESS);

        rec.emulator_detected = false;
        assert!(!pcr0_pattern_emulator_hint(&mut transport, &mut rec));
        assert!(!rec.emulator_detected);
    });
}

/// Extends PCR 7 with a synthetic `SecureBoot` measurement and asserts the vTPM
/// digest matches Windows CNG SHA-256.
fn extend_and_verify_pcr7(tpm: &mut Tpm, rec: &mut EkRecord) {
    let mut pcr7_before = [0_u8; 32];
    let mut event_digest = [0_u8; 32];
    assert!(
        bcrypt_sha256_block(
            b"SecureBoot=1;PK=OEM;KEK=MSFT;db=MSFT_UEFI_CA",
            &mut event_digest
        )
        .is_ok()
    );
    let extend = Command::new(TPM_ST_SESSIONS, TCG_CC_PCR_EXTEND)
        .u32(TPM_PCR_SECUREBOOT_POLICY)
        .password_session()
        .u32(1)
        .u16(TPM_ALG_SHA256)
        .bytes(&event_digest)
        .build();
    let mut pcr7_after = [0_u8; 32];
    {
        let mut transport = VtpmTransport(tpm);
        assert_eq!(
            tpm2_read_pcr_sha256(&mut transport, TPM_PCR_SECUREBOOT_POLICY, &mut pcr7_before),
            NtStatus::SUCCESS
        );
        assert_eq!(submit(&mut transport, rec, &extend).0, TPM_RC_SUCCESS);
        assert_eq!(
            tpm2_read_pcr_sha256(&mut transport, TPM_PCR_SECUREBOOT_POLICY, &mut pcr7_after),
            NtStatus::SUCCESS
        );
    }

    let mut chained = [0_u8; 64];
    chained[..32].copy_from_slice(&pcr7_before);
    chained[32..].copy_from_slice(&event_digest);
    let mut expected_pcr7 = [0_u8; 32];
    assert!(bcrypt_sha256_block(&chained, &mut expected_pcr7).is_ok());
    assert_eq!(
        pcr7_after, expected_pcr7,
        "vTPM PCR7 extend must match Windows CNG SHA-256"
    );
}

/// Runs a `StartAuthSession(POLICY)` -> `PolicyPCR(PCR7)` -> `FlushContext`
/// sequence using the ported Vanguard builders.
fn verify_pcr7_policy_session(tpm: &mut Tpm, rec: &mut EkRecord) {
    let mut start_cmd = [0_u8; 128];
    let start_len = tpm2_build_start_auth_session(
        handle::NULL,
        handle::NULL,
        &[0x11_u8; 32],
        &[],
        TPM_SE_POLICY,
        TPM_ALG_NULL,
        0,
        0,
        TPM_ALG_SHA256,
        &mut start_cmd,
    )
    .expect("build StartAuthSession(POLICY)");
    let mut transport = VtpmTransport(tpm);
    let (rc, raw) = submit(&mut transport, rec, &start_cmd[..start_len]);
    assert_eq!(rc, TPM_RC_SUCCESS, "StartAuthSession(POLICY) failed");
    let policy_session = Reader::new(&raw[10..]).u32();

    let pcr7_mask = pcr_mask(&[TPM_PCR_SECUREBOOT_POLICY]);
    let mut policy_cmd = [0_u8; 128];
    let policy_len = tpm2_build_policy_pcr(
        policy_session,
        &[],
        TPM_ALG_SHA256,
        pcr7_mask[0],
        pcr7_mask[1],
        pcr7_mask[2],
        &mut policy_cmd,
    )
    .expect("build PolicyPCR");
    assert_eq!(
        submit(&mut transport, rec, &policy_cmd[..policy_len]).0,
        TPM_RC_SUCCESS,
        "TPM2_PolicyPCR(PCR7) failed"
    );

    let mut flush_cmd = [0_u8; 16];
    let flush_len = tpm2_build_flush_context(policy_session, &mut flush_cmd).expect("flush");
    assert_eq!(
        submit(&mut transport, rec, &flush_cmd[..flush_len]).0,
        TPM_RC_SUCCESS
    );
}

#[test]
fn uefi_secureboot_pcr_extend_policy_and_verified_quote() {
    each_generation(|tpm| {
        let mut rec = EkRecord::default();
        extend_and_verify_pcr7(tpm, &mut rec);
        verify_pcr7_policy_session(tpm, &mut rec);

        // Create AK, Quote PCR 7 + PCR 14 via `tpm2_build_quote`, and verify the
        // ECDSA-SHA256 quote signature with `TPM2_VerifySignature`.
        let ak_handle = {
            let mut transport = VtpmTransport(tpm);
            let (rc, raw) = submit(
                &mut transport,
                &mut rec,
                &build_create_primary_ak(TPM_RH_ENDORSEMENT),
            );
            assert_eq!(rc, TPM_RC_SUCCESS);
            Reader::new(&raw[10..]).u32()
        };

        let qualifying = [0x42_u8; 32];
        let quote_mask = pcr_mask(&[TPM_PCR_SECUREBOOT_POLICY, TPM_PCR_BOOT_AUTHORITY]);
        let mut quote_cmd = [0_u8; 128];
        let quote_len = tpm2_build_quote(
            ak_handle,
            &qualifying,
            TPM_ALG_NULL,
            TPM_ALG_SHA256,
            TPM_ALG_SHA256,
            quote_mask[0],
            quote_mask[1],
            quote_mask[2],
            &mut quote_cmd,
        )
        .expect("build Quote");
        let (attested, signature) = {
            let mut transport = VtpmTransport(tpm);
            let (rc, raw) = submit(&mut transport, &mut rec, &quote_cmd[..quote_len]);
            assert_eq!(rc, TPM_RC_SUCCESS, "TPM2_Quote failed");
            let mut r = Reader::new(&raw[10..]);
            let param_size = usize::try_from(r.u32()).expect("param size");
            let mut pr = Reader::new(r.take(param_size));
            (pr.sized().to_vec(), pr.rest().to_vec())
        };

        let mut attest = Reader::new(&attested);
        assert_eq!(attest.u32(), TPM_GENERATED_VALUE);
        assert_eq!(attest.u16(), TPM_ST_ATTEST_QUOTE);

        let mut attest_digest = [0_u8; 32];
        assert!(bcrypt_sha256_block(&attested, &mut attest_digest).is_ok());
        assert_eq!(
            support::verify(tpm, ak_handle, &attest_digest, &signature),
            TPM_RC_SUCCESS,
            "ECDSA quote signature must verify against AK"
        );

        attest_digest[0] ^= 0x01;
        assert_ne!(
            support::verify(tpm, ak_handle, &attest_digest, &signature),
            TPM_RC_SUCCESS
        );

        let mut flush_cmd = [0_u8; 16];
        let flush_ak_len = tpm2_build_flush_context(ak_handle, &mut flush_cmd).expect("flush");
        let mut transport = VtpmTransport(tpm);
        assert_eq!(
            submit(&mut transport, &mut rec, &flush_cmd[..flush_ak_len]).0,
            TPM_RC_SUCCESS
        );
    });
}

/// Creates a primary RSA-2048 EK, persists it at `TPM_EK_HANDLE_RSA2048`, and
/// verifies `ek_read_public_wrapped` succeeds against `EK_HANDLE_ORDER[0]`.
fn provision_and_read_persistent_ek(tpm: &mut Tpm, rec: &mut EkRecord) {
    let mut transport = VtpmTransport(tpm);
    let (rc, raw) = submit(&mut transport, rec, &build_create_primary_rsa_ek());
    assert_eq!(rc, TPM_RC_SUCCESS, "CreatePrimary(RSA-2048 EK) failed");
    let ek_transient = Reader::new(&raw[10..]).u32();

    let evict_persist = Command::new(TPM_ST_SESSIONS, TCG_CC_EVICT_CONTROL)
        .u32(handle::OWNER)
        .u32(ek_transient)
        .password_session()
        .u32(TPM_EK_HANDLE_RSA2048)
        .build();
    assert_eq!(
        submit(&mut transport, rec, &evict_persist).0,
        TPM_RC_SUCCESS,
        "EvictControl(persist EK) failed"
    );

    let mut flush_cmd = [0_u8; 16];
    let flush_len = tpm2_build_flush_context(ek_transient, &mut flush_cmd).expect("flush");
    assert_eq!(
        submit(&mut transport, rec, &flush_cmd[..flush_len]).0,
        TPM_RC_SUCCESS
    );

    let mut ek_rsp = [0_u8; 1024];
    let used = ek_read_public_wrapped(&mut transport, rec, EK_HANDLE_ORDER[0], &mut ek_rsp)
        .expect("ek_read_public_wrapped(0x8101_0001)");
    assert!(used > 10);
}

#[test]
fn ek_provisioning_make_and_activate_credential_and_certify() {
    each_generation(|tpm| {
        let mut rec = EkRecord::default();
        provision_and_read_persistent_ek(tpm, &mut rec);

        // Create AK and read its Name for MakeCredential / ActivateCredential.
        let (ak_handle, ak_name) = {
            let mut transport = VtpmTransport(tpm);
            let (rc, raw) = submit(
                &mut transport,
                &mut rec,
                &build_create_primary_ak(handle::OWNER),
            );
            assert_eq!(rc, TPM_RC_SUCCESS, "CreatePrimary(AK) failed");
            let ak = Reader::new(&raw[10..]).u32();
            let mut ak_rsp = [0_u8; 1024];
            let used = ek_read_public_wrapped(&mut transport, &mut rec, ak, &mut ak_rsp)
                .expect("ek_read_public_wrapped(AK)");
            let mut r = Reader::new(&ak_rsp[10..used]);
            let _pub_area = r.sized();
            (ak, r.sized().to_vec())
        };

        // TPM2_MakeCredential (TCG 0x0168) -> wrap 32-byte challenge secret.
        let secret = [0xCD_u8; 32];
        let make_cred = Command::new(TPM_ST_NO_SESSIONS, TCG_CC_MAKE_CREDENTIAL)
            .u32(TPM_EK_HANDLE_RSA2048)
            .sized(&secret)
            .sized(&ak_name)
            .build();
        let (credential_blob, encrypted_secret) = {
            let mut transport = VtpmTransport(tpm);
            let (rc, raw) = submit(&mut transport, &mut rec, &make_cred);
            assert_eq!(rc, TPM_RC_SUCCESS, "TPM2_MakeCredential failed");
            let mut r = Reader::new(&raw[10..]);
            (r.sized().to_vec(), r.sized().to_vec())
        };

        // TPM2_ActivateCredential via `tpm2_build_activate_credential`.
        let mut act_cmd = [0_u8; 1024];
        let act_len = tpm2_build_activate_credential(
            ak_handle,
            TPM_EK_HANDLE_RSA2048,
            TPM_RS_PW,
            &credential_blob,
            &encrypted_secret,
            &mut act_cmd,
        )
        .expect("build ActivateCredential");
        {
            let mut transport = VtpmTransport(tpm);
            let (rc, raw) = submit(&mut transport, &mut rec, &act_cmd[..act_len]);
            assert_eq!(rc, TPM_RC_SUCCESS, "TPM2_ActivateCredential failed");
            let mut r = Reader::new(&raw[10..]);
            let _param_size = r.u32();
            assert_eq!(
                r.sized(),
                secret,
                "ActivateCredential must recover exact challenge secret"
            );
        }

        // TPM2_Certify via `tpm2_build_certify` + `tpm2_parse_certify_response`
        // + cryptographic verification via `TPM2_VerifySignature`.
        let nonce = b"vgk-certify-nonce";
        let mut cert_cmd = [0_u8; 128];
        let cert_len = tpm2_build_certify(
            TPM_EK_HANDLE_RSA2048,
            ak_handle,
            nonce,
            TPM_ALG_NULL,
            TPM_ALG_SHA256,
            &mut cert_cmd,
        )
        .expect("build Certify");
        let parsed = {
            let mut transport = VtpmTransport(tpm);
            let (rc, raw) = submit(&mut transport, &mut rec, &cert_cmd[..cert_len]);
            assert_eq!(rc, TPM_RC_SUCCESS, "TPM2_Certify failed");
            tpm2_parse_certify_response(&raw).expect("tpm2_parse_certify_response")
        };
        assert_eq!(parsed.extra_data, nonce);
        assert_eq!(parsed.signature_alg, TPM_ALG_ECDSA);
        assert_eq!(parsed.signature_hash_alg, TPM_ALG_SHA256);

        let mut ci_digest = [0_u8; 32];
        assert!(bcrypt_sha256_block(&parsed.attest_blob, &mut ci_digest).is_ok());
        assert_eq!(
            support::verify(tpm, ak_handle, &ci_digest, &parsed.signature_wire),
            TPM_RC_SUCCESS,
            "TPM2_Certify signature must verify"
        );

        let mut flush_cmd = [0_u8; 16];
        let flush_ak_len = tpm2_build_flush_context(ak_handle, &mut flush_cmd).expect("flush");
        let evict_remove = Command::new(TPM_ST_SESSIONS, TCG_CC_EVICT_CONTROL)
            .u32(handle::OWNER)
            .u32(TPM_EK_HANDLE_RSA2048)
            .password_session()
            .u32(TPM_EK_HANDLE_RSA2048)
            .build();
        let mut transport = VtpmTransport(tpm);
        assert_eq!(
            submit(&mut transport, &mut rec, &flush_cmd[..flush_ak_len]).0,
            TPM_RC_SUCCESS
        );
        assert_eq!(
            submit(&mut transport, &mut rec, &evict_remove).0,
            TPM_RC_SUCCESS
        );
    });
}

/// Defines `TPM_NV_INDEX_RSA2048_EKCERT` and writes `cert_der` in <= 512-byte
/// chunks.
fn provision_nv_ek_cert(tpm: &mut Tpm, rec: &mut EkRecord, cert_der: &[u8]) {
    let nv_attrs: u32 = (1 << 1) | (1 << 17) | (1 << 18);
    let mut nv_public = Vec::new();
    nv_public.extend_from_slice(&TPM_NV_INDEX_RSA2048_EKCERT.to_be_bytes());
    nv_public.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
    nv_public.extend_from_slice(&nv_attrs.to_be_bytes());
    nv_public.extend_from_slice(&0_u16.to_be_bytes());
    nv_public.extend_from_slice(
        &u16::try_from(cert_der.len())
            .expect("cert fits u16")
            .to_be_bytes(),
    );

    let define = Command::new(TPM_ST_SESSIONS, TCG_CC_NV_DEFINE_SPACE)
        .u32(handle::OWNER)
        .password_session()
        .sized(&[])
        .sized(&nv_public)
        .build();
    let mut transport = VtpmTransport(tpm);
    assert_eq!(
        submit(&mut transport, rec, &define).0,
        TPM_RC_SUCCESS,
        "NV_DefineSpace(EK cert) failed"
    );

    let mut offset = 0usize;
    while offset < cert_der.len() {
        let chunk = (cert_der.len() - offset).min(512);
        let write = Command::new(TPM_ST_SESSIONS, TCG_CC_NV_WRITE)
            .u32(handle::OWNER)
            .u32(TPM_NV_INDEX_RSA2048_EKCERT)
            .password_session()
            .sized(&cert_der[offset..offset + chunk])
            .u16(u16::try_from(offset).expect("offset"))
            .build();
        assert_eq!(
            submit(&mut transport, rec, &write).0,
            TPM_RC_SUCCESS,
            "NV_Write at offset {offset} failed"
        );
        offset += chunk;
    }
}

/// Verifies negative X.509 EK-profile branches (`CA=TRUE` and missing
/// `OID_TCG_EKCERT`).
fn assert_negative_ek_cert_branches() {
    let mut bad_ca = EkRecord::default();
    let bad_ca_der = build_x509_ek_cert_der(true, true, false);
    bad_ca.have_cert = true;
    bad_ca.cert_len = u32::try_from(bad_ca_der.len()).expect("len");
    bad_ca.cert_der[..bad_ca_der.len()].copy_from_slice(&bad_ca_der);
    assert_eq!(
        cert_validate_tcg_ek_profile(&mut bad_ca),
        NtStatus::INVALID_PARAMETER_MIX
    );
    assert!(bad_ca.cert_basic_constraints_ca);
    assert!(!bad_ca.cert_parsed_ok);

    let mut no_eku = EkRecord::default();
    let no_eku_der = build_x509_ek_cert_der(false, false, false);
    no_eku.have_cert = true;
    no_eku.cert_len = u32::try_from(no_eku_der.len()).expect("len");
    no_eku.cert_der[..no_eku_der.len()].copy_from_slice(&no_eku_der);
    assert_eq!(
        cert_validate_tcg_ek_profile(&mut no_eku),
        NtStatus::INVALID_PARAMETER_MIX
    );
    assert!(!no_eku.cert_eku_ekcert_ok);
    assert!(!no_eku.cert_parsed_ok);
}

#[test]
fn x509_ek_certificate_nv_extract_validate_and_negative_branches() {
    each_generation(|tpm| {
        let mut rec = EkRecord::default();
        let cert_der = build_x509_ek_cert_der(false, true, true);
        assert!(
            cert_der.len() > usize::try_from(TPM_NV_SLICE_MAX).expect("slice max"),
            "cert must span multiple NV chunks"
        );

        provision_nv_ek_cert(tpm, &mut rec, &cert_der);
        {
            let mut transport = VtpmTransport(tpm);
            assert_eq!(
                extract_ek_certificate(
                    &mut transport,
                    &mut rec,
                    handle::OWNER,
                    TPM_NV_INDEX_RSA2048_EKCERT,
                ),
                NtStatus::SUCCESS
            );
        }

        assert!(rec.have_cert);
        let cert_len = usize::try_from(rec.cert_len).expect("cert len");
        assert_eq!(&rec.cert_der[..cert_len], cert_der.as_slice());

        assert_eq!(cert_validate_tcg_ek_profile(&mut rec), NtStatus::SUCCESS);
        assert!(rec.cert_parsed_ok);
        assert!(rec.cert_eku_ekcert_ok);
        assert!(!rec.cert_basic_constraints_ca);
        assert!(rec.cert_subjectalt_critical);
        assert_eq!(&rec.cert_tpm_manuf[..4], b"AMD ");
        assert_eq!(&rec.cert_tpm_model[..12], b"AMD PSP fTPM");
        assert_eq!(&rec.cert_tpm_version[..6], b"3.94.2");
        assert_ne!(rec.cert_issuer_hash, [0_u8; 32]);
        assert_ne!(rec.cert_subject_hash, [0_u8; 32]);
        assert_eq!(&rec.cert_serial[..4], &[0x01, 0x23, 0x45, 0x67]);

        assert_negative_ek_cert_branches();

        let tpm_sha1 = support::digest(tpm, TPM_ALG_SHA1, &cert_der[..512]);
        let mut cng_sha1 = [0_u8; 20];
        assert!(bcrypt_sha1_block(&cert_der[..512], &mut cng_sha1).is_ok());
        assert_eq!(tpm_sha1, cng_sha1, "vTPM SHA-1 must match Windows CNG");

        let tpm_sha256 = support::digest(tpm, TPM_ALG_SHA256, &cert_der[..512]);
        let mut cng_sha256 = [0_u8; 32];
        assert!(bcrypt_sha256_block(&cert_der[..512], &mut cng_sha256).is_ok());
        assert_eq!(
            tpm_sha256, cng_sha256,
            "vTPM SHA-256 must match Windows CNG"
        );

        assert!(!vgk_root_is_pinned_microsoft(&cert_der));
        assert!(!vgk_root_is_pinned_microsoft(&[]));
    });
}

#[test]
fn ek_handles_and_nv_cert_probes_return_well_formed_responses() {
    each_generation(|tpm| {
        let mut transport = VtpmTransport(tpm);
        let mut rec = EkRecord::default();
        let mut rsp = [0_u8; 1024];

        for &ek_handle in &EK_HANDLE_ORDER {
            let res = ek_read_public_wrapped(&mut transport, &mut rec, ek_handle, &mut rsp);
            if res.is_err() {
                assert_eq!(rec.reason, TpmReason::ReadPubFailed);
                assert_eq!(
                    rec.last_tpm_rc & 0xFF,
                    0x8B,
                    "unexpected RC {:#x} for ReadPublic({ek_handle:#010x})",
                    rec.last_tpm_rc
                );
            }
        }

        for nv_index in [TPM_NV_INDEX_RSA2048_EKCERT, TPM_NV_INDEX_ECC_P256_EKCERT] {
            let cmd = Command::new(TPM_ST_NO_SESSIONS, TPM_CC_NV_READ_PUBLIC)
                .u32(nv_index)
                .build();
            let (rc, raw) = submit(&mut transport, &mut rec, &cmd);
            assert!(raw.len() >= 10);
            assert!(
                rc == TPM_RC_SUCCESS || (rc & 0xFF) == 0x8B,
                "unexpected RC {rc:#x} for NV_ReadPublic({nv_index:#010x})"
            );
        }
    });
}

#[test]
fn auth_session_hmac_and_flush_succeed() {
    each_generation(|tpm| {
        let mut transport = VtpmTransport(tpm);
        let mut rec = EkRecord::default();

        let mut start_cmd = [0_u8; 128];
        let start_len = tpm2_build_start_auth_session(
            handle::NULL,
            handle::NULL,
            &[0xA5_u8; 32],
            &[],
            TPM_SE_HMAC,
            TPM_ALG_NULL,
            0,
            0,
            TPM_ALG_SHA256,
            &mut start_cmd,
        )
        .expect("build StartAuthSession(HMAC)");
        let (rc, raw) = submit(&mut transport, &mut rec, &start_cmd[..start_len]);
        assert_eq!(rc, TPM_RC_SUCCESS, "StartAuthSession(HMAC) failed");
        let session_handle = Reader::new(&raw[10..]).u32();

        let mut flush_cmd = [0_u8; 16];
        let flush_len = tpm2_build_flush_context(session_handle, &mut flush_cmd).expect("flush");
        assert_eq!(
            submit(&mut transport, &mut rec, &flush_cmd[..flush_len]).0,
            TPM_RC_SUCCESS
        );
    });
}

#[test]
fn van68_severity_classification_and_escalation_branches() {
    let mut rec = EkRecord::default();
    let mut cache = EkCache::default();

    // FallbackPath escalates from Notice(2) to Warn(5) at >= 4 failures.
    rec.reason = TpmReason::FallbackPath;
    cache.consecutive_failures = 3;
    assert_eq!(classify_band(&rec, Some(&cache)), (Band::Notice, 2));
    cache.consecutive_failures = 4;
    assert_eq!(classify_band(&rec, Some(&cache)), (Band::Warn, 5));

    // EmulatorDetected escalates from Warn(5) to Hard(6) when baseline_valid.
    rec.reason = TpmReason::EmulatorDetected;
    cache.baseline_valid = false;
    assert_eq!(classify_band(&rec, Some(&cache)), (Band::Warn, 5));
    cache.baseline_valid = true;
    assert_eq!(classify_band(&rec, Some(&cache)), (Band::Hard, 6));

    // QuoteFailed -> Hard(6) + QuoteSigBad.
    rec.reason = TpmReason::QuoteFailed;
    assert_eq!(classify_band(&rec, Some(&cache)), (Band::Hard, 6));
    assert_eq!(reason_to_wire_code(rec.reason), Van68SubCause::QuoteSigBad);
    assert_eq!(
        van68_emit_orchestrator(&rec, Some(&cache)),
        NtStatus::SUCCESS
    );

    // CertParseFailed -> Warn(5) + TpmOrModule.
    rec.reason = TpmReason::CertParseFailed;
    assert_eq!(classify_band(&rec, Some(&cache)), (Band::Warn, 5));
    assert_eq!(reason_to_wire_code(rec.reason), Van68SubCause::TpmOrModule);
    assert_eq!(
        van68_emit_orchestrator(&rec, Some(&cache)),
        NtStatus::SUCCESS
    );
}

/// Builds a minimal DER PKCS#7 `ContentInfo { signedData }` wrapping
/// `embedded_certs` inside the `[0]` (`0xA0`) certificates field.
fn build_pkcs7_signed_data(oid: &[u8], embedded_certs: &[&[u8]]) -> Vec<u8> {
    let mut certs_body = Vec::new();
    for cert in embedded_certs {
        certs_body.extend_from_slice(cert);
    }
    let mut sd_body = Vec::new();
    sd_body.extend_from_slice(&der_tlv(ASN1_TAG_INTEGER, &[0x01])); // version = 1
    sd_body.extend_from_slice(&der_tlv(ASN1_TAG_SET, &[])); // digestAlgorithms
    sd_body.extend_from_slice(&der_tlv(ASN1_TAG_SEQUENCE, &[])); // encapContentInfo
    sd_body.extend_from_slice(&der_tlv(0xA0, &certs_body)); // [0] certificates
    let signed_data = der_tlv(ASN1_TAG_SEQUENCE, &sd_body);

    let mut outer = der_tlv(ASN1_TAG_OID, oid);
    outer.extend_from_slice(&der_tlv(0xA0, &signed_data));
    der_tlv(ASN1_TAG_SEQUENCE, &outer)
}

/// Wraps `pkcs7` inside an `EFI_VARIABLE_AUTHENTICATION_2` payload.
fn build_efi_var_auth2(cert_type_guid: [u8; 16], pkcs7: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(40 + pkcs7.len());
    out.extend_from_slice(&[0xEA, 0x07, 12, 31, 13, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    let dw_length = u32::try_from(24 + pkcs7.len()).expect("dwLength fits u32");
    out.extend_from_slice(&dw_length.to_le_bytes());
    out.extend_from_slice(&0x0200_u16.to_le_bytes()); // wRevision
    out.extend_from_slice(&0x0EF1_u16.to_le_bytes()); // WIN_CERT_TYPE_EFI_GUID
    out.extend_from_slice(&cert_type_guid);
    out.extend_from_slice(pkcs7);
    out
}

#[test]
fn uefi_authority_parse_and_pkcs7_chain_branches() {
    each_generation(|tpm| {
        let leaf_cert = der_tlv(ASN1_TAG_SEQUENCE, b"leaf-signer-cert");
        let root_cert = der_tlv(ASN1_TAG_SEQUENCE, b"test-root-ca-cert");
        let pkcs7 = build_pkcs7_signed_data(&PKCS7_SIGNED_DATA_OID, &[&leaf_cert, &root_cert]);

        // 1. `vgk_uefi_authority_parse` error & success branches.
        assert_eq!(
            vgk_uefi_authority_parse(&[0_u8; 39]).unwrap_err(),
            NtStatus::INVALID_BUFFER_SIZE
        );
        let mut bad_dw = build_efi_var_auth2(EFI_CERT_TYPE_PKCS7_GUID, &pkcs7);
        bad_dw[16..20].copy_from_slice(&20_u32.to_le_bytes());
        assert_eq!(
            vgk_uefi_authority_parse(&bad_dw).unwrap_err(),
            NtStatus::DATA_ERROR
        );

        let mut oversized_dw = build_efi_var_auth2(EFI_CERT_TYPE_PKCS7_GUID, &pkcs7);
        oversized_dw[16..20].copy_from_slice(&9999_u32.to_le_bytes());
        assert_eq!(
            vgk_uefi_authority_parse(&oversized_dw).unwrap_err(),
            NtStatus::INVALID_BUFFER_SIZE
        );

        let wrong_guid = build_efi_var_auth2([0xAA_u8; 16], &pkcs7);
        let wrong_view = vgk_uefi_authority_parse(&wrong_guid).expect("parse wrong guid");
        assert!(!wrong_view.cert_type_match_pkcs7);

        let valid_var = build_efi_var_auth2(EFI_CERT_TYPE_PKCS7_GUID, &pkcs7);
        let view = vgk_uefi_authority_parse(&valid_var).expect("parse valid EFI_VAR_AUTH2");
        assert!(view.timestamp_present);
        assert_eq!(view.w_revision, 0x0200);
        assert!(view.cert_type_match_pkcs7);
        assert_eq!(view.pkcs7_body, pkcs7.as_slice());

        // 2. `vgk_uefi_authority_chain_to_microsoft` error branches.
        assert_eq!(
            vgk_uefi_authority_chain_to_microsoft(&[0_u8; 15]),
            NtStatus::INVALID_PARAMETER
        );
        assert_eq!(
            vgk_uefi_authority_chain_to_microsoft(&[0x31_u8; 20]),
            NtStatus::DATA_ERROR
        );
        let wrong_oid = build_pkcs7_signed_data(&[0x2A, 0x86, 0x48, 0x01], &[&root_cert]);
        assert_eq!(
            vgk_uefi_authority_chain_to_microsoft(&wrong_oid),
            NtStatus::DATA_ERROR
        );

        // Unpinned cert must be rejected with `STATUS_INVALID_SIGNATURE`.
        assert_eq!(
            vgk_uefi_authority_chain_to_microsoft(view.pkcs7_body),
            NtStatus::INVALID_SIGNATURE
        );

        // 3. Pin the root cert's SHA-1 thumbprint (computed by the vTPM itself!) and
        //    verify the exact PKCS#7 chain walker returns `SUCCESS`.
        let root_thumb: [u8; 20] = support::digest(tpm, TPM_ALG_SHA1, &root_cert)
            .try_into()
            .expect("SHA-1 is 20 bytes");
        assert_eq!(
            vgk_uefi_authority_chain_to_roots(view.pkcs7_body, &[root_thumb]),
            NtStatus::SUCCESS
        );
    });
}

#[test]
fn provisioned_ecc_ek_cert_passes_tcg_profile_validation() {
    each_generation(|tpm| {
        let mut transport = VtpmTransport(tpm);
        let mut rec = EkRecord::default();
        let status = extract_ek_certificate(
            &mut transport,
            &mut rec,
            handle::OWNER,
            TPM_NV_INDEX_ECC_P256_EKCERT,
        );
        // On a clean checkout without `.tmp/test-ca/ek_test.cer`, 0x01C0000A is
        // not provisioned; skip validation in that case.
        if status == NtStatus::DEVICE_DATA_ERROR && (rec.last_tpm_rc & 0xFF) == 0x8B {
            return;
        }
        assert_eq!(
            status,
            NtStatus::SUCCESS,
            "extract ECC EK cert from 0x01C0000A"
        );
        assert!(rec.have_cert);
        assert!(rec.cert_len > 0);

        assert_eq!(cert_validate_tcg_ek_profile(&mut rec), NtStatus::SUCCESS);
        assert!(rec.cert_parsed_ok);
        assert!(!rec.cert_basic_constraints_ca);
        assert!(rec.cert_eku_ekcert_ok);
        assert!(rec.cert_subjectalt_critical);
        assert_eq!(&rec.cert_tpm_model[..4], b"AMD\0");
        assert_ne!(rec.cert_issuer_hash, [0_u8; 32]);
    });
}
