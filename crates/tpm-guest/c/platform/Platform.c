//** Introduction
//
// The parts of the platform the TPM asks of it that are not memory, time or
// entropy, and the entry points that run the TPM.
//
// The TPM leaves through _plat__Fail() when it fails and expects never to be
// returned to from there. Wherever it is, the failure must end up back at
// whatever called into the TPM, which is what the jump is for: every entry point
// sets it before it calls in.

#include "Tpm.h"

#include <platform_interface/platform_to_tpm_interface.h>

#include "PlatformInternal.h"
#include "PulzarEkCert.h"
#include "PulzarEps.h"
#include "PulzarRsaEkCert.h"

TpmPlatformSources PlatformSources;

// The state of the platform that is only a flag.
static int s_powerLost;

PlatformJump PlatformFailure;

// The TPM2_Startup(TPM_SU_CLEAR) command, as bytes.
static unsigned char s_startupClear[] = {0x80, 0x01, 0x00, 0x00, 0x00, 0x0C,
                                         0x00, 0x00, 0x01, 0x44, 0x00, 0x00};

// Returns non-zero when a TPM response buffer holds TPM_RC_SUCCESS.
static int ResponseOk(const unsigned char* response, uint32_t size)
{
    return size >= 10 && !g_inFailureMode && response[6] == 0 && response[7] == 0
           && response[8] == 0 && response[9] == 0;
}

// Creates the standard TCG ECC NIST P-256 Endorsement Key (EK Credential
// Profile L-2) from the endorsement hierarchy and persists it at 0x81010002.
static int ProvisionEccEk(void)
{
    // TPM2_CreatePrimary(TPM_RH_ENDORSEMENT, TCG L-2 ECC NIST P-256 EK).
    unsigned char createPrimary[] = {
        // Header: TPM_ST_SESSIONS, size = 163 (0xA3), TPM_CC_CreatePrimary
        0x80, 0x02, 0x00, 0x00, 0x00, 0xA3, 0x00, 0x00, 0x01, 0x31,
        // primaryHandle = TPM_RH_ENDORSEMENT
        0x40, 0x00, 0x00, 0x0B,
        // authArea: size = 9, TPM_RS_PW, empty nonce/attrs/hmac
        0x00, 0x00, 0x00, 0x09, 0x40, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00,
        // inSensitive (empty)
        0x00, 0x04, 0x00, 0x00, 0x00, 0x00,
        // inPublic: size = 122 (0x7A)
        0x00, 0x7A,
        // type = TPM_ALG_ECC (0x0023), nameAlg = TPM_ALG_SHA256 (0x000B)
        0x00, 0x23, 0x00, 0x0B,
        // objectAttributes = fixedTPM|fixedParent|sensitiveDataOrigin|adminWithPolicy|restricted|decrypt
        0x00, 0x03, 0x00, 0xB2,
        // authPolicy = TCG PolicyA (32 bytes)
        0x00, 0x20,
        0x83, 0x71, 0x97, 0x67, 0x44, 0x84, 0xB3, 0xF8,
        0x1A, 0x90, 0xCC, 0x8D, 0x46, 0xA5, 0xD7, 0x24,
        0xFD, 0x52, 0xD7, 0x6E, 0x06, 0x52, 0x0B, 0x64,
        0xF2, 0xA1, 0xDA, 0x1B, 0x33, 0x14, 0x69, 0xAA,
        // parameters: AES-128-CFB, scheme=NULL, curve=NIST_P256, kdf=NULL
        0x00, 0x06, 0x00, 0x80, 0x00, 0x43, 0x00, 0x10, 0x00, 0x03, 0x00, 0x10,
        // unique.ecc.x = 32 zero bytes
        0x00, 0x20,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        // unique.ecc.y = 32 zero bytes
        0x00, 0x20,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        // outsideInfo (empty), creationPCR (count = 0)
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
    unsigned char  response[512];
    unsigned char* responseBuffer = response;
    uint32_t       responseSize   = sizeof(response);
    //
    TpmPlatformExecute(sizeof(createPrimary), createPrimary, &responseSize, &responseBuffer);
    if(!ResponseOk(responseBuffer, responseSize) || responseSize < 14)
        return FALSE;

    // TPM2_EvictControl(TPM_RH_OWNER, ekHandle, 0x81010002).
    unsigned char evictControl[] = {
        0x80, 0x02, 0x00, 0x00, 0x00, 0x23, 0x00, 0x00, 0x01, 0x20,
        0x40, 0x00, 0x00, 0x01,
        responseBuffer[10], responseBuffer[11], responseBuffer[12], responseBuffer[13],
        0x00, 0x00, 0x00, 0x09, 0x40, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x81, 0x01, 0x00, 0x02};
    unsigned char flushContext[] = {
        0x80, 0x01, 0x00, 0x00, 0x00, 0x0E, 0x00, 0x00, 0x01, 0x65,
        responseBuffer[10], responseBuffer[11], responseBuffer[12], responseBuffer[13]};

    responseBuffer = response;
    responseSize   = sizeof(response);
    TpmPlatformExecute(sizeof(evictControl), evictControl, &responseSize, &responseBuffer);
    if(!ResponseOk(responseBuffer, responseSize))
        return FALSE;

    responseBuffer = response;
    responseSize   = sizeof(response);
    TpmPlatformExecute(sizeof(flushContext), flushContext, &responseSize, &responseBuffer);
    return ResponseOk(responseBuffer, responseSize);
}

#if PULZAR_EK_CERT_PRESENT
// Defines NV index 0x01C0000A (TPM_NV_INDEX_ECC_P256_EKCERT) and writes the
// embedded DER EK certificate in <= 512-byte chunks.
static int ProvisionEccEkCert(void)
{
    uint32_t       certLen = (uint32_t)sizeof(PULZAR_EK_CERT);
    unsigned char  defineSpace[] = {
        // Header: TPM_ST_SESSIONS, size = 45 (0x2D), TPM_CC_NV_DefineSpace
        0x80, 0x02, 0x00, 0x00, 0x00, 0x2D, 0x00, 0x00, 0x01, 0x2A,
        // authHandle = TPM_RH_OWNER
        0x40, 0x00, 0x00, 0x01,
        // authArea: size = 9, TPM_RS_PW, empty nonce/attrs/hmac
        0x00, 0x00, 0x00, 0x09, 0x40, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00,
        // auth (empty)
        0x00, 0x00,
        // publicInfo: size = 14 (0x0E)
        0x00, 0x0E,
        // nvIndex = 0x01C0000A (ECC NIST P-256 EK cert)
        0x01, 0xC0, 0x00, 0x0A,
        // nameAlg = TPM_ALG_SHA256
        0x00, 0x0B,
        // attributes = OWNERWRITE | PPREAD | OWNERREAD | AUTHREAD
        0x00, 0x07, 0x00, 0x02,
        // authPolicy (empty)
        0x00, 0x00,
        // dataSize
        (unsigned char)(certLen >> 8), (unsigned char)(certLen & 0xFFu)};
    unsigned char  response[64];
    unsigned char* responseBuffer = response;
    uint32_t       responseSize   = sizeof(response);
    //
    TpmPlatformExecute(sizeof(defineSpace), defineSpace, &responseSize, &responseBuffer);
    if(!ResponseOk(responseBuffer, responseSize))
        return FALSE;

    for(uint32_t offset = 0; offset < certLen;)
    {
        uint32_t      chunk = certLen - offset;
        unsigned char writeCmd[35 + 512];
        uint32_t      total;
        //
        if(chunk > 512u)
            chunk = 512u;
        total = 35u + chunk;
        writeCmd[0]  = 0x80;
        writeCmd[1]  = 0x02;
        writeCmd[2]  = (unsigned char)(total >> 24);
        writeCmd[3]  = (unsigned char)(total >> 16);
        writeCmd[4]  = (unsigned char)(total >> 8);
        writeCmd[5]  = (unsigned char)(total & 0xFFu);
        writeCmd[6]  = 0x00;
        writeCmd[7]  = 0x00;
        writeCmd[8]  = 0x01;
        writeCmd[9]  = 0x37;  // TPM_CC_NV_Write
        writeCmd[10] = 0x40;
        writeCmd[11] = 0x00;
        writeCmd[12] = 0x00;
        writeCmd[13] = 0x01;  // TPM_RH_OWNER
        writeCmd[14] = 0x01;
        writeCmd[15] = 0xC0;
        writeCmd[16] = 0x00;
        writeCmd[17] = 0x0A;  // nvIndex
        writeCmd[18] = 0x00;
        writeCmd[19] = 0x00;
        writeCmd[20] = 0x00;
        writeCmd[21] = 0x09;  // authSize
        writeCmd[22] = 0x40;
        writeCmd[23] = 0x00;
        writeCmd[24] = 0x00;
        writeCmd[25] = 0x09;  // TPM_RS_PW
        writeCmd[26] = 0x00;
        writeCmd[27] = 0x00;
        writeCmd[28] = 0x00;
        writeCmd[29] = 0x00;
        writeCmd[30] = 0x00;
        writeCmd[31] = (unsigned char)(chunk >> 8);
        writeCmd[32] = (unsigned char)(chunk & 0xFFu);
        memcpy(writeCmd + 33, PULZAR_EK_CERT + offset, chunk);
        writeCmd[33 + chunk] = (unsigned char)(offset >> 8);
        writeCmd[34 + chunk] = (unsigned char)(offset & 0xFFu);

        responseBuffer = response;
        responseSize   = sizeof(response);
        TpmPlatformExecute(total, writeCmd, &responseSize, &responseBuffer);
        if(!ResponseOk(responseBuffer, responseSize))
            return FALSE;
        offset += chunk;
    }
    return TRUE;
}
#endif

// Creates the standard TCG RSA 2048 Endorsement Key (EK Credential Profile
// L-1) from the endorsement hierarchy and persists it at 0x81010001. This is
// the EK Windows' Get-TpmEndorsementKeyInfo reports by default, so an OS that
// expects an RSA EK and its certificate finds both.
static int ProvisionRsaEk(void)
{
    // TPM2_CreatePrimary(TPM_RH_ENDORSEMENT, TCG L-1 RSA 2048 EK). Every byte
    // after the 256-bit unique size is zero (the all-zero unique of the default
    // template, then empty outsideInfo and creationPCR), so only the 93-byte
    // prefix is spelled out and the array's tail is zero-initialized.
    unsigned char createPrimary[355] = {
        // Header: TPM_ST_SESSIONS, size = 355 (0x0163), TPM_CC_CreatePrimary
        0x80, 0x02, 0x00, 0x00, 0x01, 0x63, 0x00, 0x00, 0x01, 0x31,
        // primaryHandle = TPM_RH_ENDORSEMENT
        0x40, 0x00, 0x00, 0x0B,
        // authArea: size = 9, TPM_RS_PW, empty nonce/attrs/hmac
        0x00, 0x00, 0x00, 0x09, 0x40, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00,
        // inSensitive (empty)
        0x00, 0x04, 0x00, 0x00, 0x00, 0x00,
        // inPublic: size = 314 (0x013A)
        0x01, 0x3A,
        // type = TPM_ALG_RSA (0x0001), nameAlg = TPM_ALG_SHA256 (0x000B)
        0x00, 0x01, 0x00, 0x0B,
        // objectAttributes = fixedTPM|fixedParent|sensitiveDataOrigin|adminWithPolicy|restricted|decrypt
        0x00, 0x03, 0x00, 0xB2,
        // authPolicy = TCG PolicyA (32 bytes)
        0x00, 0x20,
        0x83, 0x71, 0x97, 0x67, 0x44, 0x84, 0xB3, 0xF8,
        0x1A, 0x90, 0xCC, 0x8D, 0x46, 0xA5, 0xD7, 0x24,
        0xFD, 0x52, 0xD7, 0x6E, 0x06, 0x52, 0x0B, 0x64,
        0xF2, 0xA1, 0xDA, 0x1B, 0x33, 0x14, 0x69, 0xAA,
        // parameters: AES-128-CFB, scheme=NULL, keyBits=2048, exponent=0 (default)
        0x00, 0x06, 0x00, 0x80, 0x00, 0x43, 0x00, 0x10, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00,
        // unique.rsa size = 256 (0x0100); the 256-byte modulus and the empty
        // outsideInfo/creationPCR that follow are left zero by initialization.
        0x01, 0x00};
    // RSA 2048 makes the CreatePrimary response (which carries the public key)
    // larger than the ECC one, so the buffer is sized for it.
    unsigned char  response[1024];
    unsigned char* responseBuffer = response;
    uint32_t       responseSize   = sizeof(response);
    //
    TpmPlatformExecute(sizeof(createPrimary), createPrimary, &responseSize, &responseBuffer);
    if(!ResponseOk(responseBuffer, responseSize) || responseSize < 14)
        return FALSE;

    // TPM2_EvictControl(TPM_RH_OWNER, ekHandle, 0x81010001).
    unsigned char evictControl[] = {
        0x80, 0x02, 0x00, 0x00, 0x00, 0x23, 0x00, 0x00, 0x01, 0x20,
        0x40, 0x00, 0x00, 0x01,
        responseBuffer[10], responseBuffer[11], responseBuffer[12], responseBuffer[13],
        0x00, 0x00, 0x00, 0x09, 0x40, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x81, 0x01, 0x00, 0x01};
    unsigned char flushContext[] = {
        0x80, 0x01, 0x00, 0x00, 0x00, 0x0E, 0x00, 0x00, 0x01, 0x65,
        responseBuffer[10], responseBuffer[11], responseBuffer[12], responseBuffer[13]};

    responseBuffer = response;
    responseSize   = sizeof(response);
    TpmPlatformExecute(sizeof(evictControl), evictControl, &responseSize, &responseBuffer);
    if(!ResponseOk(responseBuffer, responseSize))
        return FALSE;

    responseBuffer = response;
    responseSize   = sizeof(response);
    TpmPlatformExecute(sizeof(flushContext), flushContext, &responseSize, &responseBuffer);
    return ResponseOk(responseBuffer, responseSize);
}

#if PULZAR_RSA_EK_CERT_PRESENT
// Defines NV index 0x01C00002 (TPM_NV_INDEX_RSA2048_EKCERT) and writes the
// embedded DER EK certificate in <= 512-byte chunks.
static int ProvisionRsaEkCert(void)
{
    uint32_t       certLen = (uint32_t)sizeof(PULZAR_RSA_EK_CERT);
    unsigned char  defineSpace[] = {
        // Header: TPM_ST_SESSIONS, size = 45 (0x2D), TPM_CC_NV_DefineSpace
        0x80, 0x02, 0x00, 0x00, 0x00, 0x2D, 0x00, 0x00, 0x01, 0x2A,
        // authHandle = TPM_RH_OWNER
        0x40, 0x00, 0x00, 0x01,
        // authArea: size = 9, TPM_RS_PW, empty nonce/attrs/hmac
        0x00, 0x00, 0x00, 0x09, 0x40, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00,
        // auth (empty)
        0x00, 0x00,
        // publicInfo: size = 14 (0x0E)
        0x00, 0x0E,
        // nvIndex = 0x01C00002 (RSA 2048 EK cert)
        0x01, 0xC0, 0x00, 0x02,
        // nameAlg = TPM_ALG_SHA256
        0x00, 0x0B,
        // attributes = OWNERWRITE | PPREAD | OWNERREAD | AUTHREAD
        0x00, 0x07, 0x00, 0x02,
        // authPolicy (empty)
        0x00, 0x00,
        // dataSize
        (unsigned char)(certLen >> 8), (unsigned char)(certLen & 0xFFu)};
    unsigned char  response[64];
    unsigned char* responseBuffer = response;
    uint32_t       responseSize   = sizeof(response);
    //
    TpmPlatformExecute(sizeof(defineSpace), defineSpace, &responseSize, &responseBuffer);
    if(!ResponseOk(responseBuffer, responseSize))
        return FALSE;

    for(uint32_t offset = 0; offset < certLen;)
    {
        uint32_t      chunk = certLen - offset;
        unsigned char writeCmd[35 + 512];
        uint32_t      total;
        //
        if(chunk > 512u)
            chunk = 512u;
        total = 35u + chunk;
        writeCmd[0]  = 0x80;
        writeCmd[1]  = 0x02;
        writeCmd[2]  = (unsigned char)(total >> 24);
        writeCmd[3]  = (unsigned char)(total >> 16);
        writeCmd[4]  = (unsigned char)(total >> 8);
        writeCmd[5]  = (unsigned char)(total & 0xFFu);
        writeCmd[6]  = 0x00;
        writeCmd[7]  = 0x00;
        writeCmd[8]  = 0x01;
        writeCmd[9]  = 0x37;  // TPM_CC_NV_Write
        writeCmd[10] = 0x40;
        writeCmd[11] = 0x00;
        writeCmd[12] = 0x00;
        writeCmd[13] = 0x01;  // TPM_RH_OWNER
        writeCmd[14] = 0x01;
        writeCmd[15] = 0xC0;
        writeCmd[16] = 0x00;
        writeCmd[17] = 0x02;  // nvIndex
        writeCmd[18] = 0x00;
        writeCmd[19] = 0x00;
        writeCmd[20] = 0x00;
        writeCmd[21] = 0x09;  // authSize
        writeCmd[22] = 0x40;
        writeCmd[23] = 0x00;
        writeCmd[24] = 0x00;
        writeCmd[25] = 0x09;  // TPM_RS_PW
        writeCmd[26] = 0x00;
        writeCmd[27] = 0x00;
        writeCmd[28] = 0x00;
        writeCmd[29] = 0x00;
        writeCmd[30] = 0x00;
        writeCmd[31] = (unsigned char)(chunk >> 8);
        writeCmd[32] = (unsigned char)(chunk & 0xFFu);
        memcpy(writeCmd + 33, PULZAR_RSA_EK_CERT + offset, chunk);
        writeCmd[33 + chunk] = (unsigned char)(offset >> 8);
        writeCmd[34 + chunk] = (unsigned char)(offset & 0xFFu);

        responseBuffer = response;
        responseSize   = sizeof(response);
        TpmPlatformExecute(total, writeCmd, &responseSize, &responseBuffer);
        if(!ResponseOk(responseBuffer, responseSize))
            return FALSE;
        offset += chunk;
    }
    return TRUE;
}
#endif

//*** TpmPlatformConfigure()
// Chooses where the TPM's time and entropy come from, and its cancel flag.
void TpmPlatformConfigure(const TpmPlatformSources* sources)
{
    PlatformSources = *sources;
}

//*** TpmPlatformPowerOn()
// Powers the TPM on and starts it. If the hypervisor has marked the memory for
// resuming — a saved block it carried across a power cycle, written back in —
// the TPM takes its state up from that block, keeping the keys and the data it
// sealed before; otherwise the memory is erased and a TPM is manufactured in it
// afresh, as firmware would a TPM of its own.
TpmPlatformStatus TpmPlatformPowerOn(void)
{
    unsigned char  response[16];
    unsigned char* responseBuffer = response;
    uint32_t       responseSize   = sizeof(response);
    // Whether to resume from the block the hypervisor wrote back rather than
    // manufacture afresh. It is taken up once, here: a later power on resumes
    // only if it too is marked, so a resume that fails falls back to a fresh
    // manufacture when the hypervisor powers on again without marking it.
    int            resuming       = PlatformNvRestoring();
    //
    PlatformNvClearRestoring();
    // Manufacturing a TPM ignores a cryptography library that will not start,
    // so it is started here, where a processor it cannot run on is refused.
    if(BnSupportLibInit() == FALSE)
        return TPM_PLATFORM_NO_CRYPTOGRAPHY;
    // A TPM manufactured afresh starts from an erased block; one resuming keeps
    // the block it was handed.
    if(!resuming)
        PlatformNvErase();
    // The TPM's memory is enabled whether it is manufactured in it or resumed
    // from it.
    _plat__NVEnable(NULL, 0);
    PlatformClockReset();
    PlatformEntropyReset();
    s_powerLost = TRUE;
    // A TPM that fails while it is manufactured, resumed or initialized is one
    // that cannot be run.
    if(PlatformSetJump(&PlatformFailure) != 0)
        return resuming ? TPM_PLATFORM_NOT_INITIALIZED : TPM_PLATFORM_NOT_MANUFACTURED;
    // A TPM resuming takes its state up from the block as _TPM_Init() reads it,
    // and must not be manufactured, which would write a fresh block over it.
    if(!resuming)
    {
        if(TPM_Manufacture(MANUF_FIRST_TIME) != MANUF_OK)
            return TPM_PLATFORM_NOT_MANUFACTURED;
        // Replace the manufactured endorsement primary seed with the build-time
        // seed derived from pulzar's serial_seed() so the ECC EK is identical
        // across boots even without a restored NV block.
        _Static_assert(sizeof(gp.EPSeed.t.buffer) == sizeof(PULZAR_EPS), "EPSeed size");
        gp.EPSeed.t.size = sizeof(gp.EPSeed.t.buffer);
        memcpy(gp.EPSeed.t.buffer, PULZAR_EPS, sizeof(PULZAR_EPS));
        NV_SYNC_PERSISTENT(EPSeed);
    }
    _TPM_Init();
    if(g_inFailureMode)
        return TPM_PLATFORM_NOT_INITIALIZED;
    TpmPlatformExecute(sizeof(s_startupClear), s_startupClear, &responseSize, &responseBuffer);
    if(!ResponseOk(responseBuffer, responseSize))
        return TPM_PLATFORM_NOT_STARTED;
    if(!resuming && !ProvisionEccEk())
        return TPM_PLATFORM_NOT_STARTED;
#if PULZAR_EK_CERT_PRESENT
    if(!resuming && !ProvisionEccEkCert())
        return TPM_PLATFORM_NOT_STARTED;
#endif
    // The RSA EK and its certificate are provisioned best-effort: a failure
    // here leaves the TPM running on the ECC EK above rather than refusing to
    // start, so the OS still has a working TPM. Make these fatal once the RSA
    // path is validated on a booted vTPM.
    if(!resuming)
        (void)ProvisionRsaEk();
#if PULZAR_RSA_EK_CERT_PRESENT
    if(!resuming)
        (void)ProvisionRsaEkCert();
#endif
    return TPM_PLATFORM_RUNNING;
}

//*** TpmPlatformExecute()
// Runs one command. If the TPM fails, it jumps back here and is run again,
// which answers with the response of a TPM in failure mode.
void TpmPlatformExecute(uint32_t        requestSize,
                        unsigned char*  request,
                        uint32_t*       responseSize,
                        unsigned char** response)
{
    PlatformSetJump(&PlatformFailure);
    ExecuteCommand(requestSize, request, responseSize, response);
}

//*** TpmPlatformFailed()
// Whether the TPM is in failure mode.
int TpmPlatformFailed(void)
{
    return g_inFailureMode;
}

//*** _plat__Fail()
// This is the platform depended failure exit for the TPM.
LIB_EXPORT NORETURN void _plat__Fail(void)
{
    PlatformLongJump(&PlatformFailure);
}

//*** _plat__IsCanceled()
// Check if the cancel flag is set
//  Return Type: int
//      TRUE(1)         if cancel flag is set
//      FALSE(0)        if cancel flag is not set
LIB_EXPORT int _plat__IsCanceled(void)
{
    return PlatformSources.cancel != NULL && *PlatformSources.cancel != 0;
}

//*** _plat__LocalityGet()
// Get the most recent command locality in locality value form.
// The TPM serves locality zero only.
LIB_EXPORT unsigned char _plat__LocalityGet(void)
{
    return 0;
}

//*** _plat__WasPowerLost()
// Test whether power was lost before a _TPM_Init. This clears the indication, as
// the TPM expects: it is read in one place.
//  Return Type: int
//      TRUE(1)         power was lost
//      FALSE(0)        power was not lost
LIB_EXPORT int _plat__WasPowerLost(void)
{
    int retVal  = s_powerLost;
    s_powerLost = FALSE;
    return retVal;
}

//*** _plat__PhysicalPresenceAsserted()
// Check if physical presence is signaled. There is no one to press anything.
//  Return Type: int
//      TRUE(1)         if physical presence is signaled
//      FALSE(0)        if physical presence is not signaled
LIB_EXPORT int _plat__PhysicalPresenceAsserted(void)
{
    return FALSE;
}

//*** _plat__GetPlatformManufactureData()
// The platform has no data to keep in the TPM's persistent data.
LIB_EXPORT void _plat__GetPlatformManufactureData(uint8_t* pPlatformPersistentData,
                                                  uint32_t bufferSize)
{
    memset(pPlatformPersistentData, 0xFF, bufferSize);
}
