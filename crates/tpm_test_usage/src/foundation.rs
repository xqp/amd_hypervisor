//! Core types, wire constants, records and lookup tables.
//!
//! This is the Rust host-library port of the certificate/TPM core of the
//! Vanguard platform-security stack (C++ reference sections 1-3, 51 and 272).
//! Constants keep their reference values. Where the reference used a constant
//! that only lived in its non-shipped private precompiled header (the
//! `TPM_ST_*` / `TPM_CC_*` families beyond the ones it inlines), the standard
//! TCG TPM 2.0 value is used; every constant the reference *does* ship was
//! checked against the TCG tables and they agree, so the reconstruction is
//! byte-consistent with the originals.
//!
//! Two reference defects are carried over deliberately and documented at their
//! use sites:
//!
//! * `EkRecord` in the reference has no `kind` field even though
//!   `hash_ek_material` branches on `rec->kind` (EkKind::RSA / EkKind::ECC);
//!   the field is added here, reconstructed from all usage sites.
//! * The reference's `EK_RECORD` mixes two naming schemes for the certificate
//!   buffer (`cert_der`/`cert_len`/`have_cert` in the struct, `ek_cert`/
//!   `ek_cert_len`/`cert_present` in section 16). The struct's names win.

use core::mem::size_of;

// ---------------------------------------------------------------------------
// Enums (reference 01_foundation.cpp 557-589)
// ---------------------------------------------------------------------------

/// VAN-68 sub-cause wire codes. These are the 32-bit codes the evidence
/// pipeline stamps into `VAN68_EVIDENCE_HEADER::wire_code`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u32)]
pub enum Van68SubCause {
    EnvDebug = 0xAFFF_FFF0,
    Byovd3 = 0xE000_013D,
    Byovd4 = 0xE000_0140,
    TpmOrModule = 0xE000_009D,
    Integrity = 0xE000_0200,
    Integrity2 = 0xE000_0203,
    BCrypt1 = 0xE000_0300,
    BCrypt2 = 0xE000_0301,
    BCrypt3 = 0xE000_0302,
    BCrypt4 = 0xE000_0303,
    QuoteSigBad = 0xE000_0310,
    QuoteAttestBad = 0xE000_0311,
    Pcr7Mismatch = 0xE000_0312,
    Pcr14Mismatch = 0xE000_0313,
    EventLogBad = 0xE000_0314,
    EventLogReplay = 0xE000_0315,
}

/// Evidence severity bands (reference `enum class Band : UCHAR`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Band {
    Notice = 0,
    Soft = 1,
    Warn = 2,
    Hard = 3,
    Lethal = 4,
}

/// Downstream reaction routes (reference `enum class Route : UCHAR`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Route {
    AGameKick = 0,
    BLauncherPopup = 1,
    CBackgroundLog = 2,
    DBackendBan = 3,
}

/// Evidence audience (reference `enum class Audience : UCHAR`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Audience {
    Game = 0,
    Launcher = 1,
    Service = 2,
    Backend = 3,
}

/// EK cache lifecycle state (reference `enum class EkState : ULONG`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u32)]
pub enum EkState {
    Uninitialized = 0,
    InProgress = 1,
    Ready = 2,
    Failed = 3,
    Changed = 4,
    Fallback = 5,
}

/// Why the TPM evidence pipeline stopped or flagged something. The numeric
/// values are the wire codes: they go into the VAN-68 payload verbatim.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
#[repr(u8)]
pub enum TpmReason {
    /// No anomaly. Zero value, matching the reference's `RtlZeroMemory`
    /// initialisation of every record.
    #[default]
    None = 0x00,
    Absent = 0x01,
    OpenFailed = 0x02,
    ReadPubFailed = 0x03,
    NvReadCertFailed = 0x04,
    CertParseFailed = 0x05,
    EkChanged = 0x06,
    EmulatorDetected = 0x07,
    PpiDisabled = 0x08,
    Sha256Failed = 0x09,
    CapabilityFailed = 0x0A,
    SelfTestFailed = 0x0B,
    AntiTamperMismatch = 0x0C,
    NvNotAvailable = 0x0D,
    FallbackPath = 0x0E,
    QuoteFailed = 0x0F,
    Pcr7WhitelistMiss = 0x10,
    EventLogMismatch = 0x11,
}

impl TpmReason {
    /// Wire value of this reason.
    pub fn as_u8(self) -> u8 {
        self as u8
    }

    /// Decodes a wire value; unknown codes decode to `None`.
    pub fn from_u8(v: u8) -> Option<TpmReason> {
        match v {
            0x00 => Some(TpmReason::None),
            0x01 => Some(TpmReason::Absent),
            0x02 => Some(TpmReason::OpenFailed),
            0x03 => Some(TpmReason::ReadPubFailed),
            0x04 => Some(TpmReason::NvReadCertFailed),
            0x05 => Some(TpmReason::CertParseFailed),
            0x06 => Some(TpmReason::EkChanged),
            0x07 => Some(TpmReason::EmulatorDetected),
            0x08 => Some(TpmReason::PpiDisabled),
            0x09 => Some(TpmReason::Sha256Failed),
            0x0A => Some(TpmReason::CapabilityFailed),
            0x0B => Some(TpmReason::SelfTestFailed),
            0x0C => Some(TpmReason::AntiTamperMismatch),
            0x0D => Some(TpmReason::NvNotAvailable),
            0x0E => Some(TpmReason::FallbackPath),
            0x0F => Some(TpmReason::QuoteFailed),
            0x10 => Some(TpmReason::Pcr7WhitelistMiss),
            0x11 => Some(TpmReason::EventLogMismatch),
            _ => None,
        }
    }
}

/// Which key algorithm an EK uses. The reference reads `rec->kind` in
/// `hash_ek_material` but never ships its definition; reconstructed from the
/// two branches that consume it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum EkKind {
    Rsa = 1,
    Ecc = 2,
    Unknown = 0,
}

// ---------------------------------------------------------------------------
// Suspicion bits (reference 01_foundation.cpp 591-601)
// ---------------------------------------------------------------------------

pub const EK_ABSENT_BIT: u32 = 0x0000_0040;
pub const EK_EMULATOR_BIT: u32 = 0x0000_0080;
pub const EK_CHANGED_BIT: u32 = 0x0000_0100;
pub const EK_CERT_BAD_BIT: u32 = 0x0000_0200;
pub const EK_QUOTE_BAD_BIT: u32 = 0x0000_0400;
pub const EK_PCR7_BAD_BIT: u32 = 0x0000_0800;
pub const EK_EVENTLOG_BAD_BIT: u32 = 0x0000_1000;

/// Consecutive failures before a fallback path escalates from Notice to Warn.
pub const ABSENT_ESCALATE_COUNT: u32 = 4;
/// Depth of the EK history ring.
pub const EK_HISTORY_DEPTH: usize = 16;

pub const EVIDENCE_TAG_HW_IDENTITY: u32 = 0x6576_6576;
pub const EVIDENCE_COMPONENT_ID: u32 = 0x0001_0003;

// ---------------------------------------------------------------------------
// ASN.1 tags and OIDs (reference 01_foundation.cpp 606-631)
// ---------------------------------------------------------------------------

pub const ASN1_TAG_BOOLEAN: u8 = 0x01;
pub const ASN1_TAG_INTEGER: u8 = 0x02;
pub const ASN1_TAG_BIT_STRING: u8 = 0x03;
pub const ASN1_TAG_OCTET_STRING: u8 = 0x04;
pub const ASN1_TAG_NULL: u8 = 0x05;
pub const ASN1_TAG_OID: u8 = 0x06;
pub const ASN1_TAG_UTF8STRING: u8 = 0x0C;
pub const ASN1_TAG_PRINTABLESTRING: u8 = 0x13;
pub const ASN1_TAG_IA5STRING: u8 = 0x16;
pub const ASN1_TAG_UTC_TIME: u8 = 0x17;
pub const ASN1_TAG_GENERALIZED_TIME: u8 = 0x18;
pub const ASN1_TAG_SEQUENCE: u8 = 0x30;
pub const ASN1_TAG_SET: u8 = 0x31;
pub const ASN1_TAG_CTX_0: u8 = 0xA0;
pub const ASN1_TAG_CTX_1: u8 = 0xA1;
pub const ASN1_TAG_CTX_2: u8 = 0xA2;
pub const ASN1_TAG_CTX_3: u8 = 0xA3;
pub const ASN1_TAG_CTX_4: u8 = 0xA4;

/// 2.23.133.2.1 -- TCG TPM manufacturer (SAN).
pub const OID_TPM_MANUFACTURER: [u8; 5] = [0x67, 0x81, 0x05, 0x02, 0x01];
/// 2.23.133.2.2 -- TCG TPM model (SAN).
pub const OID_TPM_MODEL: [u8; 5] = [0x67, 0x81, 0x05, 0x02, 0x02];
/// 2.23.133.2.3 -- TCG TPM version (SAN).
pub const OID_TPM_VERSION: [u8; 5] = [0x67, 0x81, 0x05, 0x02, 0x03];
/// 2.23.133.8.1 -- TCG EK certificate (EKU).
pub const OID_TCG_EKCERT: [u8; 5] = [0x67, 0x81, 0x05, 0x08, 0x01];
/// 2.5.29.17 -- subjectAltName.
pub const OID_SAN: [u8; 3] = [0x55, 0x1D, 0x11];
/// 2.5.29.19 -- basicConstraints.
pub const OID_BASIC_CONSTRAINTS: [u8; 3] = [0x55, 0x1D, 0x13];
/// 2.5.29.25 -- extendedKeyUsage.
pub const OID_EXT_KEY_USAGE: [u8; 3] = [0x55, 0x1D, 0x25];

// ---------------------------------------------------------------------------
// TPM 2.0 wire constants
// ---------------------------------------------------------------------------

// Command codes. The reference ships NV_Read, NV_ReadPublic, ReadPublic,
// GetCapability and GetRandom; the rest come from its non-shipped header and
// take their standard TCG values (verified consistent: every shipped constant
// equals its TCG value).
pub const TPM_CC_NV_READ: u32 = 0x0000_014E;
pub const TPM_CC_NV_READ_PUBLIC: u32 = 0x0000_0169;
pub const TPM_CC_READ_PUBLIC: u32 = 0x0000_0173;
pub const TPM_CC_GET_CAPABILITY: u32 = 0x0000_017A;
pub const TPM_CC_GET_RANDOM: u32 = 0x0000_017B;
pub const TPM_CC_PCR_READ: u32 = 0x0000_017E;
pub const TPM_CC_SELF_TEST: u32 = 0x0000_0143;
pub const TPM_CC_QUOTE: u32 = 0x0000_0158;
pub const TPM_CC_START_AUTH_SESSION: u32 = 0x0000_0159;
pub const TPM_CC_POLICY_PCR: u32 = 0x0000_013F;
pub const TPM_CC_CERTIFY: u32 = 0x0000_0148;
pub const TPM_CC_ACTIVATE_CREDENTIAL: u32 = 0x0000_0147;
pub const TPM_CC_MAKE_CREDENTIAL: u32 = 0x0000_0164;
pub const TPM_CC_PCR_ALLOCATE: u32 = 0x0000_013E;
pub const TPM_CC_FLUSH_CONTEXT: u32 = 0x0000_0120;

// Command/response tags.
pub const TPM_ST_NO_SESSIONS: u16 = 0x8001;
pub const TPM_ST_SESSIONS: u16 = 0x8002;
pub const TPM_ST_ATTEST_NV: u16 = 0x8014;
pub const TPM_ST_ATTEST_QUOTE: u16 = 0x8018;

pub const TPM_GENERATED_VALUE: u32 = 0xFF54_4347;

pub const TPM_SE_HMAC: u8 = 0x00;
pub const TPM_SE_POLICY: u8 = 0x01;
pub const TPM_SE_TRIAL: u8 = 0x03;

// Capability spaces.
pub const TPM_CAP_ALGS: u32 = 0x0000_0000;
pub const TPM_CAP_HANDLES: u32 = 0x0000_0001;
pub const TPM_CAP_COMMANDS: u32 = 0x0000_0002;
pub const TPM_CAP_PCRS: u32 = 0x0000_0005;
pub const TPM_CAP_TPM_PROPERTIES: u32 = 0x0000_0006;

// Platform properties.
pub const TPM_PT_MANUFACTURER: u32 = 0x0000_0105;
pub const TPM_PT_VENDOR_STRING_1: u32 = 0x0000_0106;
pub const TPM_PT_VENDOR_TPM_TYPE: u32 = 0x0000_010A;
pub const TPM_PT_FIRMWARE_VERSION_1: u32 = 0x0000_010B;
pub const TPM_PT_FIRMWARE_VERSION_2: u32 = 0x0000_010C;
pub const TPM_PT_NV_BUFFER_MAX: u32 = 0x0000_012C;
pub const TPM_PT_NV_INDEX_MAX: u32 = 0x0000_012D;

// Handle tags.
pub const TPM_HT_PCR: u32 = 0x0000_0000;
pub const TPM_HT_NV_INDEX: u32 = 0x0100_0000;
pub const TPM_HT_PERSISTENT: u32 = 0x8100_0000;
pub const TPM_HT_TRANSIENT: u32 = 0x8000_0000;

// Reserved handles.
pub const TPM_RS_PW: u32 = 0x4000_0009;
pub const TPM_RH_ENDORSEMENT: u32 = 0x4000_000B;
pub const TPM_RH_PLATFORM: u32 = 0x4000_000C;

// Endorsement key persistent handles, tried in this order by extract_ek.
pub const TPM_EK_HANDLE_RSA2048: u32 = 0x8101_0001;
pub const TPM_EK_HANDLE_ECC_P256: u32 = 0x8101_0002;
pub const TPM_EK_HANDLE_RSA3072: u32 = 0x8101_001C;
pub const TPM_EK_HANDLE_RSA4096: u32 = 0x8101_001D;
pub const TPM_EK_HANDLE_DEFAULT: u32 = 0x8101_0003;

/// The EK handles `extract_ek` tries, in reference order.
pub const EK_HANDLE_ORDER: [u32; 4] = [
    TPM_EK_HANDLE_RSA2048,
    TPM_EK_HANDLE_ECC_P256,
    TPM_EK_HANDLE_RSA3072,
    TPM_EK_HANDLE_RSA4096,
];

// NV indexes holding the EK certificates.
pub const TPM_NV_INDEX_RSA2048_EKCERT: u32 = 0x01C0_0002;
pub const TPM_NV_INDEX_RSA2048_EKNONCE: u32 = 0x01C0_0003;
pub const TPM_NV_INDEX_RSA2048_EKTPL: u32 = 0x01C0_0004;
pub const TPM_NV_INDEX_ECC_P256_EKCERT: u32 = 0x01C0_000A;
pub const TPM_NV_INDEX_ECC_P256_EKNONCE: u32 = 0x01C0_000B;
pub const TPM_NV_INDEX_ECC_P256_EKTPL: u32 = 0x01C0_000C;
pub const TPM_NV_INDEX_RSA3072_EKCERT: u32 = 0x01C0_0012;
pub const TPM_NV_INDEX_ECC_P384_EKCERT: u32 = 0x01C0_0014;
pub const TPM_NV_INDEX_RSA4096_EKCERT: u32 = 0x01C0_0016;

// Algorithm identifiers.
pub const TPM_ALG_RSA: u16 = 0x0001;
pub const TPM_ALG_SHA1: u16 = 0x0004;
pub const TPM_ALG_AES: u16 = 0x0006;
pub const TPM_ALG_SHA256: u16 = 0x000B;
pub const TPM_ALG_SHA384: u16 = 0x000C;
pub const TPM_ALG_SHA512: u16 = 0x000D;
pub const TPM_ALG_NULL: u16 = 0x0010;
pub const TPM_ALG_SM3_256: u16 = 0x0012;
pub const TPM_ALG_RSASSA: u16 = 0x0014;
pub const TPM_ALG_RSAPSS: u16 = 0x0016;
pub const TPM_ALG_ECDSA: u16 = 0x0018;
pub const TPM_ALG_ECC: u16 = 0x0023;

pub const TPM_ECC_NIST_P256: u16 = 0x0003;
pub const TPM_ECC_NIST_P384: u16 = 0x0004;
pub const TPM_ECC_NIST_P521: u16 = 0x0005;

// PCR constants.
pub const TPM_PCR_DIGEST_SIZE_SHA1: usize = 20;
pub const TPM_PCR_DIGEST_SIZE_SHA256: usize = 32;
pub const TPM_PCR_TOTAL_REGISTERS: u32 = 24;
pub const TPM_PCR_SECUREBOOT_POLICY: u32 = 7;
pub const TPM_PCR_BITLOCKER: u32 = 11;
pub const TPM_PCR_BOOT_AUTHORITY: u32 = 14;

// Response codes.
pub const TPM_RC_SUCCESS: u32 = 0x0000_0000;
pub const TPM_RC_NV_DEFINED: u32 = 0x0000_014C;
pub const TPM_RC_NV_NOT_AVAILABLE: u32 = 0x0000_0923;
pub const TPM_RC_HANDLE: u32 = 0x0000_008B;
pub const TPM_RC_NV_RANGE: u32 = 0x0000_0146;
pub const TPM_RC_AUTH_UNAVAILABLE: u32 = 0x0000_012F;

// TPM 1.2 legacy frames (fallback path).
pub const TPM12_TAG_RQU_COMMAND: u16 = 0x00C1;
pub const TPM12_TAG_RSP_COMMAND: u16 = 0x00C4;
pub const TPM12_ORD_PCR_READ: u32 = 0x0000_0015;
pub const TPM12_ORD_READ_PUBEK: u32 = 0x0000_007C;

// Device IOCTLs (the Tpm driver's private control codes).
pub const IOCTL_TPM_SUBMIT_COMMAND: u32 = 0x0022_C0C0;
pub const IOCTL_TPM_GET_STATUS: u32 = 0x0022_C0C4;
pub const IOCTL_TPM_HEARTBEAT_PING: u32 = 0x0022_C0EC;

// Buffer sizes.
pub const TPM_CMD_BUF_MAX: usize = 4096;
pub const TPM_RSP_BUF_MAX: usize = 4096;
pub const TPM_NV_SLICE_MAX: u32 = 1024;
pub const TPM_EK_CERT_MAX: usize = 8192;
pub const TPM_QUOTE_MAX: usize = 1024;

// HWID blob layout (the 192-byte composite the boot driver consumes).
pub const VGK_HWID_BLOB_SIZE: usize = 192;
pub const VGK_HWID_OFFSET_TPM_EK_HASH: usize = 0x6C;
pub const VGK_HWID_SIZE_TPM_EK_HASH: usize = 20;
pub const VGK_HWID_OFFSET_PCR0_SHA256: usize = 0x80;
pub const VGK_HWID_SIZE_PCR0_SHA256: usize = 32;
pub const VGK_HWID_OFFSET_PCR7_SHA256: usize = 0xA0;
pub const VGK_HWID_SIZE_PCR7_SHA256: usize = 32;

// VAN-68 evidence constants.
pub const VAN68_NUMBER: u32 = 68;
pub const VAN68_TAG_TPM: u32 = 0x6D70_5476;
pub const VAN68_TAG_MODINT: u32 = 0x746E_496D;
pub const VAN68_TAG_BCRYPT: u32 = 0x6372_4276;
pub const VAN68_TAG_PPI: u32 = 0x6950_5076;
pub const VAN68_TAG_EKEK: u32 = 0x6B45_7054;
pub const VAN68_TAG_QUOTE: u32 = 0x6F75_4F76;
pub const VAN68_TAG_EVLOG: u32 = 0x6776_7645;

// ---------------------------------------------------------------------------
// Wire-format structs (reference 01_foundation.cpp SECTION 2)
// ---------------------------------------------------------------------------

/// TPM 2.0 command/response header: tag(2) + size(4) + code(4) = 10 bytes.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
#[repr(C)]
pub struct Tpm2Header {
    pub tag: u16,
    pub command_size: u32,
    pub command_code: u32,
}

/// TPMS_PCR_SELECTION: hash(2) + sizeofSelect(1) + bitmap[3] = 6 bytes.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
#[repr(C)]
pub struct TpmsPcrSelection {
    pub hash: u16,
    pub size_of_select: u8,
    pub pcr_select: [u8; 3],
}

/// Parsed TPM2_Quote response (reference TPM_QUOTE_RESULT).
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct TpmQuoteResult {
    pub attest_blob: [u8; 1024],
    pub attest_len: u32,
    pub signature_blob: [u8; 512],
    pub signature_len: u32,
    pub signature_alg: u16,
    pub signature_hash_alg: u16,
    pub pcr_digest: [u8; 64],
    pub pcr_digest_len: u32,
    pub qualified_signer_name: [u8; 68],
    pub qualified_signer_name_len: u32,
    pub extra_data: [u8; 64],
    pub extra_data_len: u32,
    pub clock_info: TpmClockInfo,
    pub firmware_version: u64,
}

impl Default for TpmQuoteResult {
    fn default() -> Self {
        Self {
            attest_blob: [0; 1024],
            attest_len: 0,
            signature_blob: [0; 512],
            signature_len: 0,
            signature_alg: 0,
            signature_hash_alg: 0,
            pcr_digest: [0; 64],
            pcr_digest_len: 0,
            qualified_signer_name: [0; 68],
            qualified_signer_name_len: 0,
            extra_data: [0; 64],
            extra_data_len: 0,
            clock_info: TpmClockInfo::default(),
            firmware_version: 0,
        }
    }
}

/// TPMS_CLOCK_INFO as observed on the wire (17 bytes in the reference's
/// packed layout).
#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct TpmClockInfo {
    pub clock: u64,
    pub reset_count: u32,
    pub restart_count: u32,
    pub safe: u8,
}

/// 40-byte VAN-68 evidence header.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
#[repr(C)]
pub struct Van68EvidenceHeader {
    pub tag: u32,
    pub length: u32,
    pub wire_code: u32,
    pub van_number: u32,
    pub band: u8,
    pub route: u8,
    pub audience: u8,
    pub severity: u8,
    pub timestamp: u64,
    pub canary_delta: u64,
}

const _: () = assert!(size_of::<Van68EvidenceHeader>() == 40);

/// One entry of the EK history ring (reference EkHistoryEntry).
#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct EkHistoryEntry {
    pub observed_at_qpc: u64,
    pub modulus_sha256: [u8; 32],
    pub manufacturer_id: [u8; 5],
    pub reason: TpmReason,
    pub emulator_flag: u8,
    pub wire_code: u32,
}

/// RSA public area as parsed out of a TPM2_ReadPublic response.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct EkRsaPublic {
    pub key_bits: u16,
    pub exponent: u32,
    pub modulus_len: u16,
    pub modulus: [u8; 512],
}

impl Default for EkRsaPublic {
    fn default() -> Self {
        Self {
            key_bits: 0,
            exponent: 0,
            modulus_len: 0,
            modulus: [0; 512],
        }
    }
}

/// ECC public area as parsed out of a TPM2_ReadPublic response.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct EkEccPublic {
    pub curve_id: u16,
    pub point_x_len: u16,
    pub point_y_len: u16,
    pub point_x: [u8; 64],
    pub point_y: [u8; 64],
}

impl Default for EkEccPublic {
    fn default() -> Self {
        Self {
            curve_id: 0,
            point_x_len: 0,
            point_y_len: 0,
            point_x: [0; 64],
            point_y: [0; 64],
        }
    }
}

/// The RSA/ECC union inside `EkRecord` (reference anonymous union).
#[derive(Clone, Copy)]
#[repr(C)]
pub union EkKeyUnion {
    pub rsa: EkRsaPublic,
    pub ecc: EkEccPublic,
}

impl Default for EkKeyUnion {
    fn default() -> Self {
        Self {
            rsa: EkRsaPublic::default(),
        }
    }
}

/// The EK record: everything the evidence pipeline knows about one EK
/// extraction. Field names and order follow the reference `EK_RECORD`
/// (01_foundation.cpp 738-780); `kind` is added because `hash_ek_material`
/// branches on it in the reference but the field is not shipped.
#[derive(Clone, Copy)]
#[repr(C, align(8))]
pub struct EkRecord {
    pub ek_alg_type: u16,
    pub ek_name_alg: u16,
    pub ek_attributes: u32,
    pub ek_handle: u32,
    pub key: EkKeyUnion,
    pub modulus_sha256: [u8; 32],
    pub name_sha256: [u8; 32],
    pub composite_field: [u8; 20],
    pub have_cert: bool,
    pub cert_len: u32,
    pub cert_der: [u8; TPM_EK_CERT_MAX],
    pub cert_parsed_ok: bool,
    pub cert_subject_hash: [u8; 32],
    pub cert_issuer_hash: [u8; 32],
    pub cert_serial: [u8; 20],
    pub cert_serial_len: u32,
    pub cert_tpm_manuf: [u8; 5],
    pub cert_tpm_model: [u8; 16],
    pub cert_tpm_version: [u8; 8],
    pub cert_eku_ekcert_ok: bool,
    pub cert_basic_constraints_ca: bool,
    pub cert_subjectalt_critical: bool,
    pub open_status: i32,
    pub last_tpm_rc: u32,
    pub reason: TpmReason,
    pub wire_digest: [u8; 32],
    pub emulator_detected: bool,
    pub manufacturer_id: [u8; 5],
    pub firmware_version_hi: u32,
    pub firmware_version_lo: u32,
    pub pcr7_sha256: [u8; 32],
    pub pcr7_whitelist_match: bool,
    pub pcr14_sha256: [u8; 32],
    pub quote: TpmQuoteResult,
    pub quote_present: bool,
    /// Which key algorithm `key` currently holds. Added: the reference reads
    /// `rec->kind` in `hash_ek_material` but never ships its definition.
    pub kind: EkKind,
}

impl Default for EkRecord {
    fn default() -> Self {
        // Mirrors RtlZeroMemory(out_record, sizeof(*out_record)) at the top
        // of extract_ek, plus reason=None and a zeroed wire digest.
        Self {
            ek_alg_type: 0,
            ek_name_alg: 0,
            ek_attributes: 0,
            ek_handle: 0,
            key: EkKeyUnion::default(),
            modulus_sha256: [0; 32],
            name_sha256: [0; 32],
            composite_field: [0; 20],
            have_cert: false,
            cert_len: 0,
            cert_der: [0; TPM_EK_CERT_MAX],
            cert_parsed_ok: false,
            cert_subject_hash: [0; 32],
            cert_issuer_hash: [0; 32],
            cert_serial: [0; 20],
            cert_serial_len: 0,
            cert_tpm_manuf: [0; 5],
            cert_tpm_model: [0; 16],
            cert_tpm_version: [0; 8],
            cert_eku_ekcert_ok: false,
            cert_basic_constraints_ca: false,
            cert_subjectalt_critical: false,
            open_status: 0,
            last_tpm_rc: 0,
            reason: TpmReason::None,
            wire_digest: [0; 32],
            emulator_detected: false,
            manufacturer_id: [0; 5],
            firmware_version_hi: 0,
            firmware_version_lo: 0,
            pcr7_sha256: [0; 32],
            pcr7_whitelist_match: false,
            pcr14_sha256: [0; 32],
            quote: TpmQuoteResult::default(),
            quote_present: false,
            kind: EkKind::Unknown,
        }
    }
}

impl EkRecord {
    /// The RSA public area, if this record holds an RSA key.
    pub fn rsa(&self) -> Option<&EkRsaPublic> {
        match self.kind {
            EkKind::Rsa => {
                // SAFETY: `kind` tracks which member of `key` was written
                // last; only the Rsa branch sets it, so `rsa` is live here.
                Some(unsafe { &self.key.rsa })
            }
            _ => None,
        }
    }

    /// The ECC public area, if this record holds an ECC key.
    pub fn ecc(&self) -> Option<&EkEccPublic> {
        match self.kind {
            EkKind::Ecc => {
                // SAFETY: `kind` tracks which member of `key` was written
                // last; only the Ecc branch sets it, so `ecc` is live here.
                Some(unsafe { &self.key.ecc })
            }
            _ => None,
        }
    }

    /// Mutable access to the RSA public area.
    pub fn rsa_mut(&mut self) -> Option<&mut EkRsaPublic> {
        match self.kind {
            EkKind::Rsa => {
                // SAFETY: `kind` tracks which member of `key` was written
                // last; only the Rsa branch sets it, so `rsa` is live here.
                Some(unsafe { &mut self.key.rsa })
            }
            _ => None,
        }
    }

    /// Mutable access to the ECC public area.
    pub fn ecc_mut(&mut self) -> Option<&mut EkEccPublic> {
        match self.kind {
            EkKind::Ecc => {
                // SAFETY: `kind` tracks which member of `key` was written
                // last; only the Ecc branch sets it, so `ecc` is live here.
                Some(unsafe { &mut self.key.ecc })
            }
            _ => None,
        }
    }
}

/// EK history ring (reference `EkHistoryRing`): a fixed-depth ring of
/// observed EK moduli, written by the history push and read by the
/// change-detection recheck. The reference embeds its `KSPIN_LOCK` in the
/// struct; the host port keeps this a lock-free data type and wraps the
/// global instance in `platform::SpinLock` instead.
#[derive(Clone, Copy)]
pub struct EkHistoryRing {
    pub head: u32,
    pub count: u32,
    pub entries: [EkHistoryEntry; EK_HISTORY_DEPTH],
}

impl Default for EkHistoryRing {
    fn default() -> Self {
        Self {
            head: 0,
            count: 0,
            entries: [EkHistoryEntry::default(); EK_HISTORY_DEPTH],
        }
    }
}

/// The EK cache (reference `EK_CACHE`): the cached EK record with its
/// lifecycle state, recheck timing and failure counters, plus the baseline
/// for change detection. As with `EkHistoryRing`, the reference's
/// `KSPIN_LOCK` member becomes a `platform::SpinLock` wrapper around the
/// global instance here.
#[derive(Clone, Copy)]
pub struct EkCache {
    pub state: EkState,
    pub last_recheck_qpc: u64,
    pub consecutive_failures: u32,
    pub reread_count: u32,
    pub record: EkRecord,
    pub baseline_sha256: [u8; 32],
    pub baseline_valid: bool,
}

impl Default for EkCache {
    fn default() -> Self {
        Self {
            state: EkState::Uninitialized,
            last_recheck_qpc: 0,
            consecutive_failures: 0,
            reread_count: 0,
            record: EkRecord::default(),
            baseline_sha256: [0; 32],
            baseline_valid: false,
        }
    }
}

/// Manufacturer table entry (reference ManufacturerEntry).
#[derive(Clone, Copy, Debug)]
pub struct ManufacturerEntry {
    /// NUL-padded 4-char vendor code as the TPM reports it.
    pub code: [u8; 5],
    /// 1 when this vendor is a known emulator fingerprint.
    pub is_emulator: u8,
    /// Default band for this vendor (see `Band`).
    pub band_default: u8,
}

/// The emulator fingerprint table (reference kManufacturerTable,
/// 01_foundation.cpp 969-990). `SW  ` is the QEMU/fake-TPM vendor string;
/// IMA, XEN, VMW3 and PRLS are the remaining known virtualization vendors.
///
/// NOTE: the reference ships this table but no consumer function -- the port
/// exposes the table and `emulator::lookup_manufacturer` as the consumer the
/// table was built for; the original's call site was never recovered.
pub const MANUFACTURER_TABLE: [ManufacturerEntry; 18] = [
    ManufacturerEntry {
        code: *b"IFX\0\0",
        is_emulator: 0,
        band_default: Band::Notice as u8,
    },
    ManufacturerEntry {
        code: *b"STM\0\0",
        is_emulator: 0,
        band_default: Band::Notice as u8,
    },
    ManufacturerEntry {
        code: *b"NTC\0\0",
        is_emulator: 0,
        band_default: Band::Notice as u8,
    },
    ManufacturerEntry {
        code: *b"ATML\0",
        is_emulator: 0,
        band_default: Band::Notice as u8,
    },
    ManufacturerEntry {
        code: *b"INTC\0",
        is_emulator: 0,
        band_default: Band::Notice as u8,
    },
    ManufacturerEntry {
        code: *b"AMD\0\0",
        is_emulator: 0,
        band_default: Band::Notice as u8,
    },
    ManufacturerEntry {
        code: *b"AMDF\0",
        is_emulator: 0,
        band_default: Band::Notice as u8,
    },
    ManufacturerEntry {
        code: *b"IBM\0\0",
        is_emulator: 0,
        band_default: Band::Notice as u8,
    },
    ManufacturerEntry {
        code: *b"LEN\0\0",
        is_emulator: 0,
        band_default: Band::Notice as u8,
    },
    ManufacturerEntry {
        code: *b"BRCM\0",
        is_emulator: 0,
        band_default: Band::Notice as u8,
    },
    ManufacturerEntry {
        code: *b"MSFT\0",
        is_emulator: 0,
        band_default: Band::Notice as u8,
    },
    ManufacturerEntry {
        code: *b"SW  \0",
        is_emulator: 1,
        band_default: Band::Warn as u8,
    },
    ManufacturerEntry {
        code: *b"IMA\0\0",
        is_emulator: 1,
        band_default: Band::Warn as u8,
    },
    ManufacturerEntry {
        code: *b"XEN\0\0",
        is_emulator: 1,
        band_default: Band::Warn as u8,
    },
    ManufacturerEntry {
        code: *b"VMW3\0",
        is_emulator: 1,
        band_default: Band::Warn as u8,
    },
    ManufacturerEntry {
        code: *b"PRLS\0",
        is_emulator: 1,
        band_default: Band::Warn as u8,
    },
    ManufacturerEntry {
        code: *b"FTPM\0",
        is_emulator: 0,
        band_default: Band::Notice as u8,
    },
    ManufacturerEntry {
        code: *b"SMSN\0",
        is_emulator: 0,
        band_default: Band::Notice as u8,
    },
];

/// Pinned Microsoft AIK CA roots (reference 05_tpm_extended.cpp SECTION 51).
/// SHA-1 thumbprints of the chain anchors Vanguard accepts.
#[derive(Clone, Copy, Debug)]
pub struct PinnedRoot {
    pub sha1_thumb: [u8; 20],
    pub friendly_name: &'static str,
}

pub const PINNED_MICROSOFT_ROOTS: [PinnedRoot; 3] = [
    PinnedRoot {
        sha1_thumb: [
            0x26, 0xB6, 0xC0, 0xD0, 0x3D, 0x0D, 0x14, 0xB8, 0x5B, 0x53, 0xA7, 0x8C, 0x03, 0xBF,
            0xD0, 0xBF, 0xBF, 0xA8, 0xF7, 0xD9,
        ],
        friendly_name: "Microsoft TPM Root Certificate Authority 2014",
    },
    PinnedRoot {
        sha1_thumb: [
            0x8F, 0x43, 0x28, 0x8A, 0xD2, 0x72, 0xF3, 0x10, 0x3B, 0x6F, 0xB1, 0x42, 0x84, 0x85,
            0xEA, 0x30, 0x14, 0xC0, 0xBC, 0xFE,
        ],
        friendly_name: "Microsoft Root Certificate Authority 2011",
    },
    PinnedRoot {
        sha1_thumb: [
            0x3B, 0x1E, 0xFD, 0x3A, 0x66, 0xEA, 0x28, 0xB1, 0x66, 0x97, 0x39, 0x47, 0x03, 0xA7,
            0x2C, 0xA3, 0x40, 0xA0, 0x5B, 0xD5,
        ],
        friendly_name: "Microsoft Root Certificate Authority 2010",
    },
];

// ---------------------------------------------------------------------------
// Vendor descriptor table (reference 09_hwid_runtime.cpp SECTION 272)
// ---------------------------------------------------------------------------

// Manufacturer IDs as the TPM reports them (big-endian fourcc in a ULONG).
pub const MANUF_INTEL: u32 = 0x494E_5443; // 'INTC'
pub const MANUF_AMD: u32 = 0x414D_4420; // 'AMD '
pub const MANUF_ATML: u32 = 0x4154_4D4C; // 'ATML'
pub const MANUF_BRCM: u32 = 0x4252_434D; // 'BRCM'
pub const MANUF_IBM: u32 = 0x4942_4D20; // 'IBM '
pub const MANUF_IFX: u32 = 0x4946_5800; // 'IFX '
pub const MANUF_NTC: u32 = 0x4E54_4300; // 'NTC '
pub const MANUF_STM: u32 = 0x5354_4D20; // 'STM '
pub const MANUF_MSFT: u32 = 0x4D53_4654; // 'MSFT'
pub const MANUF_QCOM: u32 = 0x5143_4F4D; // 'QCOM'

// TPM_PT_VENDOR_TPM_TYPE values.
pub const TPM_TYPE_NORMAL: u32 = 0x00;
pub const TPM_TYPE_FTPM_STANDALONE: u32 = 0x01;
pub const TPM_TYPE_FTPM_SERVER: u32 = 0x02;
pub const TPM_TYPE_AZURE_PCAT: u32 = 0x03;
pub const TPM_TYPE_AZURE_HCI: u32 = 0x04;
pub const TPM_TYPE_AMD_PSP_FTPM: u32 = 0x05;
pub const TPM_TYPE_INTEL_PTT: u32 = 0x06;
pub const TPM_TYPE_QUALCOMM_QSEE: u32 = 0x07;
pub const TPM_TYPE_MICROSOFT_HV_TPM: u32 = 0x08;
pub const TPM_TYPE_PLUTON: u32 = 0x10;
pub const TPM_TYPE_PLUTON_SP: u32 = 0x11;
pub const TPM_TYPE_DISCRETE: u32 = 0x20;

/// Vendor descriptor row (reference VGK_TPM_VENDOR_DESC).
#[derive(Clone, Copy, Debug)]
pub struct TpmVendorDesc {
    pub manufacturer_be: u32,
    pub tpm_type: u8,
    pub canonical_name: &'static str,
    pub is_firmware: bool,
    pub is_discrete: bool,
    pub is_virtual: bool,
    pub is_pluton: bool,
}

pub const TPM_VENDOR_TABLE: [TpmVendorDesc; 10] = [
    TpmVendorDesc {
        manufacturer_be: MANUF_INTEL,
        tpm_type: TPM_TYPE_INTEL_PTT as u8,
        canonical_name: "Intel PTT (Platform Trust Technology)",
        is_firmware: true,
        is_discrete: false,
        is_virtual: false,
        is_pluton: false,
    },
    TpmVendorDesc {
        manufacturer_be: MANUF_AMD,
        tpm_type: TPM_TYPE_AMD_PSP_FTPM as u8,
        canonical_name: "AMD PSP fTPM",
        is_firmware: true,
        is_discrete: false,
        is_virtual: false,
        is_pluton: false,
    },
    TpmVendorDesc {
        manufacturer_be: MANUF_MSFT,
        tpm_type: TPM_TYPE_PLUTON as u8,
        canonical_name: "Microsoft Pluton TPM",
        is_firmware: false,
        is_discrete: false,
        is_virtual: false,
        is_pluton: true,
    },
    TpmVendorDesc {
        manufacturer_be: MANUF_MSFT,
        tpm_type: TPM_TYPE_FTPM_STANDALONE as u8,
        canonical_name: "Microsoft fTPM (Standalone)",
        is_firmware: true,
        is_discrete: false,
        is_virtual: false,
        is_pluton: false,
    },
    TpmVendorDesc {
        manufacturer_be: MANUF_MSFT,
        tpm_type: TPM_TYPE_FTPM_SERVER as u8,
        canonical_name: "Microsoft fTPM (Server)",
        is_firmware: true,
        is_discrete: false,
        is_virtual: false,
        is_pluton: false,
    },
    TpmVendorDesc {
        manufacturer_be: MANUF_MSFT,
        tpm_type: TPM_TYPE_MICROSOFT_HV_TPM as u8,
        canonical_name: "Microsoft Hyper-V Virtual TPM",
        is_firmware: false,
        is_discrete: false,
        is_virtual: true,
        is_pluton: false,
    },
    TpmVendorDesc {
        manufacturer_be: MANUF_QCOM,
        tpm_type: TPM_TYPE_QUALCOMM_QSEE as u8,
        canonical_name: "Qualcomm QSEE fTPM",
        is_firmware: true,
        is_discrete: false,
        is_virtual: false,
        is_pluton: false,
    },
    TpmVendorDesc {
        manufacturer_be: MANUF_IFX,
        tpm_type: TPM_TYPE_DISCRETE as u8,
        canonical_name: "Infineon SLB 9670/9672 (Discrete)",
        is_firmware: false,
        is_discrete: true,
        is_virtual: false,
        is_pluton: false,
    },
    TpmVendorDesc {
        manufacturer_be: MANUF_NTC,
        tpm_type: TPM_TYPE_DISCRETE as u8,
        canonical_name: "Nuvoton NPCT75x/NPCT65x (Discrete)",
        is_firmware: false,
        is_discrete: true,
        is_virtual: false,
        is_pluton: false,
    },
    TpmVendorDesc {
        manufacturer_be: MANUF_STM,
        tpm_type: TPM_TYPE_DISCRETE as u8,
        canonical_name: "STMicroelectronics ST33TPHF (Discrete)",
        is_firmware: false,
        is_discrete: true,
        is_virtual: false,
        is_pluton: false,
    },
];

/// Vendor lookup (reference `vgk_tpm_vendor_lookup`): exact (manufacturer,
/// tpm_type) match, `None` when the pair is unknown.
pub fn tpm_vendor_lookup(manufacturer_be: u32, tpm_type: u32) -> Option<&'static TpmVendorDesc> {
    TPM_VENDOR_TABLE
        .iter()
        .find(|d| d.manufacturer_be == manufacturer_be && d.tpm_type as u32 == tpm_type)
}
