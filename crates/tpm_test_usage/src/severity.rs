//! 1:1 port of `02_tpm_core.cpp` sections 20 & 22:
//! `ek_read_public_wrapped`, `classify_band`, `reason_to_wire_code`, and
//! `van68_emit_orchestrator` with exact reference branches and escalation
//! rules.

use crate::{
    foundation::{
        Band, EkCache, EkRecord, TpmReason, Van68SubCause, ABSENT_ESCALATE_COUNT, EK_ABSENT_BIT,
        EK_CERT_BAD_BIT, EK_CHANGED_BIT, EK_EMULATOR_BIT, EK_EVENTLOG_BAD_BIT, EK_PCR7_BAD_BIT,
        EK_QUOTE_BAD_BIT, TPM_RC_SUCCESS, VAN68_TAG_TPM,
    },
    platform::{canary_feed, evidence, susp, update_wire_digest, TpmTransport},
    status::NtStatus,
    tpm_core::{peek_be32, tpm2_build_read_public, TPM2_HEADER_SIZE},
};

/// Exact port of `ek_read_public_wrapped` (SECTION 20).
pub fn ek_read_public_wrapped(
    transport: &mut impl TpmTransport,
    rec: &mut EkRecord,
    ek_handle: u32,
    rsp_buf: &mut [u8],
) -> Result<usize, NtStatus> {
    let mut cmd = [0u8; 32];
    let cmd_len = tpm2_build_read_public(ek_handle, &mut cmd)?;
    let (s, used) = transport.submit(&cmd[..cmd_len], rsp_buf);
    let used = used as usize;
    if !s.is_ok() || used < TPM2_HEADER_SIZE {
        rec.reason = TpmReason::ReadPubFailed;
        return Err(if s.is_ok() {
            NtStatus::INVALID_BUFFER_SIZE
        } else {
            s
        });
    }
    let rc = peek_be32(rsp_buf, 6);
    if rc != TPM_RC_SUCCESS {
        rec.last_tpm_rc = rc;
        rec.reason = TpmReason::ReadPubFailed;
        return Err(NtStatus::DEVICE_DATA_ERROR);
    }
    let _ = update_wire_digest(rec, &rsp_buf[..used]);
    Ok(used)
}

/// Exact port of `classify_band` (SECTION 22).
#[must_use]
pub fn classify_band(rec: &EkRecord, cache: Option<&EkCache>) -> (Band, u8) {
    match rec.reason {
        TpmReason::PpiDisabled => (Band::Notice, 2),
        TpmReason::FallbackPath => {
            if cache.is_some_and(|c| c.consecutive_failures >= ABSENT_ESCALATE_COUNT) {
                (Band::Warn, 5)
            } else {
                (Band::Notice, 2)
            }
        }
        TpmReason::EmulatorDetected => {
            if cache.is_some_and(|c| c.baseline_valid) {
                (Band::Hard, 6)
            } else {
                (Band::Warn, 5)
            }
        }
        TpmReason::EkChanged
        | TpmReason::AntiTamperMismatch
        | TpmReason::Pcr7WhitelistMiss
        | TpmReason::EventLogMismatch
        | TpmReason::QuoteFailed => (Band::Hard, 6),
        TpmReason::ReadPubFailed
        | TpmReason::NvReadCertFailed
        | TpmReason::CertParseFailed
        | TpmReason::Absent
        | TpmReason::OpenFailed
        | TpmReason::CapabilityFailed
        | TpmReason::SelfTestFailed
        | TpmReason::Sha256Failed
        | TpmReason::NvNotAvailable => (Band::Warn, 5),
        TpmReason::None => (Band::Notice, 2),
    }
}

/// Exact port of `reason_to_wire_code` (SECTION 22).
#[must_use]
pub const fn reason_to_wire_code(r: TpmReason) -> Van68SubCause {
    match r {
        TpmReason::Sha256Failed => Van68SubCause::BCrypt1,
        TpmReason::QuoteFailed => Van68SubCause::QuoteSigBad,
        TpmReason::Pcr7WhitelistMiss => Van68SubCause::Pcr7Mismatch,
        TpmReason::EventLogMismatch => Van68SubCause::EventLogBad,
        _ => Van68SubCause::TpmOrModule,
    }
}

/// Exact port of `van68_emit_orchestrator` (SECTION 22).
pub fn van68_emit_orchestrator(rec: &EkRecord, cache: Option<&EkCache>) -> NtStatus {
    let (band, severity) = classify_band(rec, cache);
    let wire = reason_to_wire_code(rec.reason);
    let mut payload = Vec::with_capacity(48);
    payload.extend_from_slice(&VAN68_TAG_TPM.to_le_bytes());
    payload.extend_from_slice(&(wire as u32).to_le_bytes());
    payload.push(band as u8);
    payload.push(severity);
    payload.push(rec.reason.as_u8());
    let s = evidence::push_packet(VAN68_TAG_TPM, &payload);
    if !s.is_ok() {
        return s;
    }
    canary_feed(&rec.wire_digest);
    let mag = match band {
        Band::Notice => 50,
        Band::Hard => 200,
        _ => 100,
    };
    let bit = match rec.reason {
        TpmReason::EkChanged => EK_CHANGED_BIT,
        TpmReason::EmulatorDetected => EK_EMULATOR_BIT,
        TpmReason::CertParseFailed => EK_CERT_BAD_BIT,
        TpmReason::QuoteFailed => EK_QUOTE_BAD_BIT,
        TpmReason::Pcr7WhitelistMiss => EK_PCR7_BAD_BIT,
        TpmReason::EventLogMismatch => EK_EVENTLOG_BAD_BIT,
        _ => EK_ABSENT_BIT,
    };
    susp::accumulate(bit, mag);
    NtStatus::SUCCESS
}
