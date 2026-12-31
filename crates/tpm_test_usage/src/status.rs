//! NTSTATUS type and the status codes the platform-security core uses.
//!
//! The C++ reference propagates `NTSTATUS` (a signed 32-bit value) from every
//! function; only its sign drives `NT_SUCCESS`. The standard codes keep their
//! real ntstatus.h values; the handful of pseudo-codes the reference uses that
//! do not exist in ntstatus.h (`STATUS_INVALID_BUFFER_SIZE`,
//! `STATUS_DEVICE_DATA_ERROR`, ...) are assigned free values here and are only
//! ever compared against themselves, never against a kernel.

/// Signed 32-bit NTSTATUS. `is_ok()` mirrors `NT_SUCCESS` (non-negative).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Debug)]
pub struct NtStatus(pub i32);

impl NtStatus {
    /// Mirrors `NT_SUCCESS`: the low bit of the severity is clear.
    #[inline]
    pub fn is_ok(self) -> bool {
        self.0 >= 0
    }
}

impl NtStatus {
    pub const SUCCESS: NtStatus = NtStatus(0x0000_0000);
    pub const PENDING: NtStatus = NtStatus(0x0000_0103);
    /// 0xC000000D
    pub const INVALID_PARAMETER: NtStatus = NtStatus(0xC000_000D_u32 as i32);
    /// 0xC0000023
    pub const BUFFER_TOO_SMALL: NtStatus = NtStatus(0xC000_0023_u32 as i32);
    /// 0xC0000004
    pub const INFO_LENGTH_MISMATCH: NtStatus = NtStatus(0xC000_0004_u32 as i32);
    /// 0xC000009A
    pub const INSUFFICIENT_RESOURCES: NtStatus = NtStatus(0xC000_009A_u32 as i32);
    /// 0xC0000034
    pub const OBJECT_NAME_NOT_FOUND: NtStatus = NtStatus(0xC000_0034_u32 as i32);
    /// 0xC0000022
    pub const ACCESS_DENIED: NtStatus = NtStatus(0xC000_0022_u32 as i32);
    /// Not in ntstatus.h; the reference uses it for truncated wire buffers.
    /// Value chosen to not collide with any standard code.
    pub const INVALID_BUFFER_SIZE: NtStatus = NtStatus(0xC004_0001_u32 as i32);
    /// Not in ntstatus.h; the reference uses it for a TPM response whose RC
    /// field is nonzero.
    pub const DEVICE_DATA_ERROR: NtStatus = NtStatus(0xC004_0002_u32 as i32);
    /// Not in ntstatus.h; shorthand for a DER parse failure.
    pub const DATA_ERROR: NtStatus = NtStatus(0xC004_0003_u32 as i32);
    /// Not in ntstatus.h; the reference uses it for the EK cert profile gate.
    pub const INVALID_PARAMETER_MIX: NtStatus = NtStatus(0xC004_0004_u32 as i32);
    /// Not in ntstatus.h; IRQL guard in the kernel original.
    pub const INVALID_LEVEL: NtStatus = NtStatus(0xC004_0005_u32 as i32);
    /// Not in ntstatus.h; no EK persistent handle answered ReadPublic.
    pub const NOT_FOUND: NtStatus = NtStatus(0xC004_0006_u32 as i32);
    /// 0xC00000A5 area; the reference uses it when the TPM is not ready.
    pub const DEVICE_NOT_READY: NtStatus = NtStatus(0xC004_0007_u32 as i32);
    /// Not in ntstatus.h; unsupported key type or scheme on the wire.
    pub const NOT_SUPPORTED: NtStatus = NtStatus(0xC004_0008_u32 as i32);
    /// 0xC000A000 (`STATUS_INVALID_SIGNATURE`).
    pub const INVALID_SIGNATURE: NtStatus = NtStatus(0xC000_A000_u32 as i32);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nt_success_semantics() {
        assert!(NtStatus::SUCCESS.is_ok());
        assert!(NtStatus::PENDING.is_ok());
        assert!(!NtStatus::INVALID_PARAMETER.is_ok());
        assert!(!NtStatus::BUFFER_TOO_SMALL.is_ok());
    }
}
