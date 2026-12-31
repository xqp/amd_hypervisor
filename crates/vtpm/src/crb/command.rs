//! Naming the commands the guest drives the TPM with, for the log.
//!
//! Every command carries its command code in its header. [`Named`] wraps
//! one so a log line says which command it is, and falls back to the bare
//! code where the code names no command this specification defines.

use core::fmt;

/// A command code the TPM 2.0 specification defines.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Command {
    /// `TPM_CC_NV_UndefineSpaceSpecial`.
    NvUndefineSpaceSpecial,
    /// `TPM_CC_EvictControl`.
    EvictControl,
    /// `TPM_CC_HierarchyControl`.
    HierarchyControl,
    /// `TPM_CC_NV_UndefineSpace`.
    NvUndefineSpace,
    /// `TPM_CC_ChangeEPS`.
    ChangeEps,
    /// `TPM_CC_ChangePPS`.
    ChangePps,
    /// `TPM_CC_Clear`.
    Clear,
    /// `TPM_CC_ClearControl`.
    ClearControl,
    /// `TPM_CC_ClockSet`.
    ClockSet,
    /// `TPM_CC_HierarchyChangeAuth`.
    HierarchyChangeAuth,
    /// `TPM_CC_NV_DefineSpace`.
    NvDefineSpace,
    /// `TPM_CC_PCR_Allocate`.
    PcrAllocate,
    /// `TPM_CC_PCR_SetAuthPolicy`.
    PcrSetAuthPolicy,
    /// `TPM_CC_PP_Commands`.
    PpCommands,
    /// `TPM_CC_SetPrimaryPolicy`.
    SetPrimaryPolicy,
    /// `TPM_CC_FieldUpgradeStart`.
    FieldUpgradeStart,
    /// `TPM_CC_ClockRateAdjust`.
    ClockRateAdjust,
    /// `TPM_CC_CreatePrimary`.
    CreatePrimary,
    /// `TPM_CC_NV_GlobalWriteLock`.
    NvGlobalWriteLock,
    /// `TPM_CC_GetCommandAuditDigest`.
    GetCommandAuditDigest,
    /// `TPM_CC_NV_Increment`.
    NvIncrement,
    /// `TPM_CC_NV_SetBits`.
    NvSetBits,
    /// `TPM_CC_NV_Extend`.
    NvExtend,
    /// `TPM_CC_NV_Write`.
    NvWrite,
    /// `TPM_CC_NV_WriteLock`.
    NvWriteLock,
    /// `TPM_CC_DictionaryAttackLockReset`.
    DictionaryAttackLockReset,
    /// `TPM_CC_DictionaryAttackParameters`.
    DictionaryAttackParameters,
    /// `TPM_CC_NV_ChangeAuth`.
    NvChangeAuth,
    /// `TPM_CC_PCR_Event`.
    PcrEvent,
    /// `TPM_CC_PCR_Reset`.
    PcrReset,
    /// `TPM_CC_SequenceComplete`.
    SequenceComplete,
    /// `TPM_CC_SetAlgorithmSet`.
    SetAlgorithmSet,
    /// `TPM_CC_SetCommandCodeAuditStatus`.
    SetCommandCodeAuditStatus,
    /// `TPM_CC_FieldUpgradeData`.
    FieldUpgradeData,
    /// `TPM_CC_IncrementalSelfTest`.
    IncrementalSelfTest,
    /// `TPM_CC_SelfTest`.
    SelfTest,
    /// `TPM_CC_Startup`.
    Startup,
    /// `TPM_CC_Shutdown`.
    Shutdown,
    /// `TPM_CC_StirRandom`.
    StirRandom,
    /// `TPM_CC_ActivateCredential`.
    ActivateCredential,
    /// `TPM_CC_Certify`.
    Certify,
    /// `TPM_CC_PolicyNV`.
    PolicyNv,
    /// `TPM_CC_CertifyCreation`.
    CertifyCreation,
    /// `TPM_CC_Duplicate`.
    Duplicate,
    /// `TPM_CC_GetTime`.
    GetTime,
    /// `TPM_CC_GetSessionAuditDigest`.
    GetSessionAuditDigest,
    /// `TPM_CC_NV_Read`.
    NvRead,
    /// `TPM_CC_NV_ReadLock`.
    NvReadLock,
    /// `TPM_CC_ObjectChangeAuth`.
    ObjectChangeAuth,
    /// `TPM_CC_PolicySecret`.
    PolicySecret,
    /// `TPM_CC_Rewrap`.
    Rewrap,
    /// `TPM_CC_Create`.
    Create,
    /// `TPM_CC_ECDH_ZGen`.
    EcdhZgen,
    /// `TPM_CC_HMAC`.
    Hmac,
    /// `TPM_CC_Import`.
    Import,
    /// `TPM_CC_Load`.
    Load,
    /// `TPM_CC_Quote`.
    Quote,
    /// `TPM_CC_RSA_Decrypt`.
    RsaDecrypt,
    /// `TPM_CC_HMAC_Start`.
    HmacStart,
    /// `TPM_CC_SequenceUpdate`.
    SequenceUpdate,
    /// `TPM_CC_Sign`.
    Sign,
    /// `TPM_CC_Unseal`.
    Unseal,
    /// `TPM_CC_PolicySigned`.
    PolicySigned,
    /// `TPM_CC_ContextLoad`.
    ContextLoad,
    /// `TPM_CC_ContextSave`.
    ContextSave,
    /// `TPM_CC_ECDH_KeyGen`.
    EcdhKeyGen,
    /// `TPM_CC_EncryptDecrypt`.
    EncryptDecrypt,
    /// `TPM_CC_FlushContext`.
    FlushContext,
    /// `TPM_CC_LoadExternal`.
    LoadExternal,
    /// `TPM_CC_MakeCredential`.
    MakeCredential,
    /// `TPM_CC_NV_ReadPublic`.
    NvReadPublic,
    /// `TPM_CC_PolicyAuthorize`.
    PolicyAuthorize,
    /// `TPM_CC_PolicyAuthValue`.
    PolicyAuthValue,
    /// `TPM_CC_PolicyCommandCode`.
    PolicyCommandCode,
    /// `TPM_CC_PolicyCounterTimer`.
    PolicyCounterTimer,
    /// `TPM_CC_PolicyCpHash`.
    PolicyCpHash,
    /// `TPM_CC_PolicyLocality`.
    PolicyLocality,
    /// `TPM_CC_PolicyNameHash`.
    PolicyNameHash,
    /// `TPM_CC_PolicyOR`.
    PolicyOr,
    /// `TPM_CC_PolicyTicket`.
    PolicyTicket,
    /// `TPM_CC_ReadPublic`.
    ReadPublic,
    /// `TPM_CC_RSA_Encrypt`.
    RsaEncrypt,
    /// `TPM_CC_StartAuthSession`.
    StartAuthSession,
    /// `TPM_CC_VerifySignature`.
    VerifySignature,
    /// `TPM_CC_ECC_Parameters`.
    EccParameters,
    /// `TPM_CC_FirmwareRead`.
    FirmwareRead,
    /// `TPM_CC_GetCapability`.
    GetCapability,
    /// `TPM_CC_GetRandom`.
    GetRandom,
    /// `TPM_CC_GetTestResult`.
    GetTestResult,
    /// `TPM_CC_Hash`.
    Hash,
    /// `TPM_CC_PCR_Read`.
    PcrRead,
    /// `TPM_CC_PolicyPCR`.
    PolicyPcr,
    /// `TPM_CC_PolicyRestart`.
    PolicyRestart,
    /// `TPM_CC_ReadClock`.
    ReadClock,
    /// `TPM_CC_PCR_Extend`.
    PcrExtend,
    /// `TPM_CC_PCR_SetAuthValue`.
    PcrSetAuthValue,
    /// `TPM_CC_NV_Certify`.
    NvCertify,
    /// `TPM_CC_EventSequenceComplete`.
    EventSequenceComplete,
    /// `TPM_CC_HashSequenceStart`.
    HashSequenceStart,
    /// `TPM_CC_PolicyPhysicalPresence`.
    PolicyPhysicalPresence,
    /// `TPM_CC_PolicyDuplicationSelect`.
    PolicyDuplicationSelect,
    /// `TPM_CC_PolicyGetDigest`.
    PolicyGetDigest,
    /// `TPM_CC_TestParms`.
    TestParms,
    /// `TPM_CC_Commit`.
    Commit,
    /// `TPM_CC_PolicyPassword`.
    PolicyPassword,
    /// `TPM_CC_ZGen_2Phase`.
    Zgen2Phase,
    /// `TPM_CC_EC_Ephemeral`.
    EcEphemeral,
    /// `TPM_CC_PolicyNvWritten`.
    PolicyNvWritten,
    /// `TPM_CC_PolicyTemplate`.
    PolicyTemplate,
    /// `TPM_CC_CreateLoaded`.
    CreateLoaded,
    /// `TPM_CC_PolicyAuthorizeNV`.
    PolicyAuthorizeNv,
    /// `TPM_CC_EncryptDecrypt2`.
    EncryptDecrypt2,
    /// `TPM_CC_AC_GetCapability`.
    AcGetCapability,
    /// `TPM_CC_AC_Send`.
    AcSend,
    /// `TPM_CC_Policy_AC_SendSelect`.
    PolicyAcSendSelect,
    /// `TPM_CC_CertifyX509`.
    CertifyX509,
    /// `TPM_CC_ACT_SetTimeout`.
    ActSetTimeout,
    /// `TPM_CC_ECC_Encrypt`.
    EccEncrypt,
    /// `TPM_CC_ECC_Decrypt`.
    EccDecrypt,
    /// `TPM_CC_PolicyCapability`.
    PolicyCapability,
    /// `TPM_CC_PolicyParameters`.
    PolicyParameters,
    /// `TPM_CC_NV_DefineSpace2`.
    NvDefineSpace2,
    /// `TPM_CC_NV_ReadPublic2`.
    NvReadPublic2,
    /// `TPM_CC_SetCapability`.
    SetCapability,
    /// `TPM_CC_Vendor_TCG_Test`.
    VendorTcgTest,
}

impl Command {
    /// The command a code names, or `None` where the specification defines
    /// none for it.
    #[expect(clippy::too_many_lines, reason = "one arm per TPM 2.0 command code")]
    fn from_code(code: u32) -> Option<Self> {
        Some(match code {
            0x0000_011F => Self::NvUndefineSpaceSpecial,
            0x0000_0120 => Self::EvictControl,
            0x0000_0121 => Self::HierarchyControl,
            0x0000_0122 => Self::NvUndefineSpace,
            0x0000_0124 => Self::ChangeEps,
            0x0000_0125 => Self::ChangePps,
            0x0000_0126 => Self::Clear,
            0x0000_0127 => Self::ClearControl,
            0x0000_0128 => Self::ClockSet,
            0x0000_0129 => Self::HierarchyChangeAuth,
            0x0000_012A => Self::NvDefineSpace,
            0x0000_012B => Self::PcrAllocate,
            0x0000_012C => Self::PcrSetAuthPolicy,
            0x0000_012D => Self::PpCommands,
            0x0000_012E => Self::SetPrimaryPolicy,
            0x0000_012F => Self::FieldUpgradeStart,
            0x0000_0130 => Self::ClockRateAdjust,
            0x0000_0131 => Self::CreatePrimary,
            0x0000_0132 => Self::NvGlobalWriteLock,
            0x0000_0133 => Self::GetCommandAuditDigest,
            0x0000_0134 => Self::NvIncrement,
            0x0000_0135 => Self::NvSetBits,
            0x0000_0136 => Self::NvExtend,
            0x0000_0137 => Self::NvWrite,
            0x0000_0138 => Self::NvWriteLock,
            0x0000_0139 => Self::DictionaryAttackLockReset,
            0x0000_013A => Self::DictionaryAttackParameters,
            0x0000_013B => Self::NvChangeAuth,
            0x0000_013C => Self::PcrEvent,
            0x0000_013D => Self::PcrReset,
            0x0000_013E => Self::SequenceComplete,
            0x0000_013F => Self::SetAlgorithmSet,
            0x0000_0140 => Self::SetCommandCodeAuditStatus,
            0x0000_0141 => Self::FieldUpgradeData,
            0x0000_0142 => Self::IncrementalSelfTest,
            0x0000_0143 => Self::SelfTest,
            0x0000_0144 => Self::Startup,
            0x0000_0145 => Self::Shutdown,
            0x0000_0146 => Self::StirRandom,
            0x0000_0147 => Self::ActivateCredential,
            0x0000_0148 => Self::Certify,
            0x0000_0149 => Self::PolicyNv,
            0x0000_014A => Self::CertifyCreation,
            0x0000_014B => Self::Duplicate,
            0x0000_014C => Self::GetTime,
            0x0000_014D => Self::GetSessionAuditDigest,
            0x0000_014E => Self::NvRead,
            0x0000_014F => Self::NvReadLock,
            0x0000_0150 => Self::ObjectChangeAuth,
            0x0000_0151 => Self::PolicySecret,
            0x0000_0152 => Self::Rewrap,
            0x0000_0153 => Self::Create,
            0x0000_0154 => Self::EcdhZgen,
            0x0000_0155 => Self::Hmac,
            0x0000_0156 => Self::Import,
            0x0000_0157 => Self::Load,
            0x0000_0158 => Self::Quote,
            0x0000_0159 => Self::RsaDecrypt,
            0x0000_015B => Self::HmacStart,
            0x0000_015C => Self::SequenceUpdate,
            0x0000_015D => Self::Sign,
            0x0000_015E => Self::Unseal,
            0x0000_0160 => Self::PolicySigned,
            0x0000_0161 => Self::ContextLoad,
            0x0000_0162 => Self::ContextSave,
            0x0000_0163 => Self::EcdhKeyGen,
            0x0000_0164 => Self::EncryptDecrypt,
            0x0000_0165 => Self::FlushContext,
            0x0000_0167 => Self::LoadExternal,
            0x0000_0168 => Self::MakeCredential,
            0x0000_0169 => Self::NvReadPublic,
            0x0000_016A => Self::PolicyAuthorize,
            0x0000_016B => Self::PolicyAuthValue,
            0x0000_016C => Self::PolicyCommandCode,
            0x0000_016D => Self::PolicyCounterTimer,
            0x0000_016E => Self::PolicyCpHash,
            0x0000_016F => Self::PolicyLocality,
            0x0000_0170 => Self::PolicyNameHash,
            0x0000_0171 => Self::PolicyOr,
            0x0000_0172 => Self::PolicyTicket,
            0x0000_0173 => Self::ReadPublic,
            0x0000_0174 => Self::RsaEncrypt,
            0x0000_0176 => Self::StartAuthSession,
            0x0000_0177 => Self::VerifySignature,
            0x0000_0178 => Self::EccParameters,
            0x0000_0179 => Self::FirmwareRead,
            0x0000_017A => Self::GetCapability,
            0x0000_017B => Self::GetRandom,
            0x0000_017C => Self::GetTestResult,
            0x0000_017D => Self::Hash,
            0x0000_017E => Self::PcrRead,
            0x0000_017F => Self::PolicyPcr,
            0x0000_0180 => Self::PolicyRestart,
            0x0000_0181 => Self::ReadClock,
            0x0000_0182 => Self::PcrExtend,
            0x0000_0183 => Self::PcrSetAuthValue,
            0x0000_0184 => Self::NvCertify,
            0x0000_0185 => Self::EventSequenceComplete,
            0x0000_0186 => Self::HashSequenceStart,
            0x0000_0187 => Self::PolicyPhysicalPresence,
            0x0000_0188 => Self::PolicyDuplicationSelect,
            0x0000_0189 => Self::PolicyGetDigest,
            0x0000_018A => Self::TestParms,
            0x0000_018B => Self::Commit,
            0x0000_018C => Self::PolicyPassword,
            0x0000_018D => Self::Zgen2Phase,
            0x0000_018E => Self::EcEphemeral,
            0x0000_018F => Self::PolicyNvWritten,
            0x0000_0190 => Self::PolicyTemplate,
            0x0000_0191 => Self::CreateLoaded,
            0x0000_0192 => Self::PolicyAuthorizeNv,
            0x0000_0193 => Self::EncryptDecrypt2,
            0x0000_0194 => Self::AcGetCapability,
            0x0000_0195 => Self::AcSend,
            0x0000_0196 => Self::PolicyAcSendSelect,
            0x0000_0197 => Self::CertifyX509,
            0x0000_0198 => Self::ActSetTimeout,
            0x0000_0199 => Self::EccEncrypt,
            0x0000_019A => Self::EccDecrypt,
            0x0000_019B => Self::PolicyCapability,
            0x0000_019C => Self::PolicyParameters,
            0x0000_019D => Self::NvDefineSpace2,
            0x0000_019E => Self::NvReadPublic2,
            0x0000_019F => Self::SetCapability,
            0x2000_0000 => Self::VendorTcgTest,
            _ => return None,
        })
    }
}

/// A command code shown by name: `GetCapability (0x017a)` where the code
/// names a command, and `unknown (0x017a)` where it does not.
pub(crate) struct Named(pub(crate) u32);

impl fmt::Display for Named {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match Command::from_code(self.0) {
            Some(command) => write!(f, "{command:?} ({:#06x})", self.0),
            None => write!(f, "unknown ({:#06x})", self.0),
        }
    }
}

#[cfg(test)]
mod tests {
    //! Command codes shown by name where the specification defines one, and as
    //! unknown where it does not.

    extern crate std;

    use std::string::ToString;

    use super::*;

    #[test]
    fn a_defined_code_shows_its_name() {
        assert_eq!(Named(0x0000_017A).to_string(), "GetCapability (0x017a)");
        assert_eq!(Named(0x0000_0155).to_string(), "Hmac (0x0155)");
        assert_eq!(Named(0x2000_0000).to_string(), "VendorTcgTest (0x20000000)");
    }

    #[test]
    fn an_undefined_code_shows_as_unknown() {
        // 0x0000_0123 is reserved: the specification defines no command for it.
        assert_eq!(Named(0x0000_0123).to_string(), "unknown (0x0123)");
    }
}
