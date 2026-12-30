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

TpmPlatformSources PlatformSources;

// The state of the platform that is only a flag.
static int s_powerLost;

PlatformJump PlatformFailure;

// The TPM2_Startup(TPM_SU_CLEAR) command, as bytes.
static unsigned char s_startupClear[] = {0x80, 0x01, 0x00, 0x00, 0x00, 0x0C,
                                         0x00, 0x00, 0x01, 0x44, 0x00, 0x00};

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
    if(!resuming && TPM_Manufacture(MANUF_FIRST_TIME) != MANUF_OK)
        return TPM_PLATFORM_NOT_MANUFACTURED;
    _TPM_Init();
    if(g_inFailureMode)
        return TPM_PLATFORM_NOT_INITIALIZED;
    TpmPlatformExecute(sizeof(s_startupClear), s_startupClear, &responseSize, &responseBuffer);
    // The response to a command that succeeds has the code TPM_RC_SUCCESS, which
    // is zero, in bytes six to nine.
    if(responseSize < 10 || g_inFailureMode || responseBuffer[6] != 0
       || responseBuffer[7] != 0 || responseBuffer[8] != 0 || responseBuffer[9] != 0)
        return TPM_PLATFORM_NOT_STARTED;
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
