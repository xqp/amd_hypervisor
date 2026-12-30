//** Introduction
//
// The memory the TPM keeps its state in.
//
// It is a block of RAM the TPM reads and writes as it runs; what the TPM calls
// committing it is nothing to do here, because the block is the only copy the
// TPM itself has. The hypervisor, however, may carry the block across a power
// cycle: before power on it writes a saved block in with _plat__NvImport() (or
// writes the block's memory itself and calls _plat__NvMarkRestoring()), which
// makes the next power on resume from it instead of manufacturing afresh; and
// at any quiet moment it reads the block back out with _plat__NvExport(). The
// TPM treats an erased cell as all ones.
//
// The block is given a section of its own so that the hypervisor knows where
// it is in the enclave's memory, which is how it reads and writes it directly.

#include "Tpm.h"

#include "PlatformInternal.h"

// The section the block lives in, named so the hypervisor can find it among
// the image's sections and reach the block in the enclave's memory.
#define NV_SECTION __attribute__((section(".tpmnv")))

static NV_SECTION unsigned char s_nv[NV_MEMORY_SIZE];
static int                      s_nvIsAvailable;

// Whether the next power on resumes from the block as it stands rather than
// erasing it and manufacturing the TPM afresh. The hypervisor sets it once the
// block holds a saved TPM's state; power on reads and clears it.
static int s_nvRestoring;

// Whether a range lies within the memory.
static int InRange(unsigned int offset, unsigned int size)
{
    return offset <= NV_MEMORY_SIZE && size <= NV_MEMORY_SIZE - offset;
}

//*** PlatformNvErase()
// Erases the memory, as a power cycle does.
void PlatformNvErase(void)
{
    memset(s_nv, 0xff, sizeof(s_nv));
    s_nvIsAvailable = FALSE;
}

//***_plat__NVEnable()
// Enable NV memory. The memory is in RAM and always there; what is enabled is
// the TPM's use of it.
//  Return Type: int
//      0           if success
LIB_EXPORT int _plat__NVEnable(void*  platParameter,  // platform specific parameter
                               size_t paramSize       // size of parameter
)
{
    NOT_REFERENCED(platParameter);
    NOT_REFERENCED(paramSize);
    s_nvIsAvailable = TRUE;
    return 0;
}

//***_plat__GetNvReadyState()
// Check if NV is available
//  Return Type: int
//      0               NV is available
//      1               NV is not available due to write failure
LIB_EXPORT int _plat__GetNvReadyState(void)
{
    return s_nvIsAvailable ? NV_READY : NV_WRITEFAILURE;
}

//***_plat__NvMemoryRead()
// Function: Read a chunk of NV memory
//  Return Type: int
//      TRUE(1)         offset and size is within available NV size
//      FALSE(0)        otherwise; also trigger failure mode
LIB_EXPORT int _plat__NvMemoryRead(unsigned int startOffset,  // IN: read start
                                   unsigned int size,  // IN: size of bytes to read
                                   void*        data   // OUT: data buffer
)
{
    if(!InRange(startOffset, size))
        return FALSE;
    memcpy(data, &s_nv[startOffset], size);
    return TRUE;
}

//*** _plat__NvGetChangedStatus()
// This function checks to see if the NV is different from the test value. This is
// so that NV will not be written if it has not changed.
//  Return Type: int
//      NV_HAS_CHANGED(1)       the NV location is different from the test value
//      NV_IS_SAME(0)           the NV location is the same as the test value
//      NV_INVALID_LOCATION(-1) the NV location is invalid; also triggers failure mode
LIB_EXPORT int _plat__NvGetChangedStatus(
    unsigned int startOffset,  // IN: read start
    unsigned int size,         // IN: size of bytes to read
    void*        data          // IN: data buffer
)
{
    if(!InRange(startOffset, size))
        return NV_INVALID_LOCATION;
    return memcmp(&s_nv[startOffset], data, size) != 0;
}

//***_plat__NvMemoryWrite()
// This function is used to update NV memory.
//  Return Type: int
//      TRUE(1)         offset and size is within available NV size
//      FALSE(0)        otherwise; also trigger failure mode
LIB_EXPORT int _plat__NvMemoryWrite(unsigned int startOffset,  // IN: write start
                                    unsigned int size,  // IN: size of bytes to write
                                    void*        data   // OUT: data buffer
)
{
    if(!InRange(startOffset, size))
        return FALSE;
    memcpy(&s_nv[startOffset], data, size);
    return TRUE;
}

//***_plat__NvMemoryClear()
// Function is used to set a range of NV memory bytes to the erased state, which
// is all ones.
LIB_EXPORT int _plat__NvMemoryClear(unsigned int startOffset,  // IN: clear start
                                    unsigned int size  // IN: number of bytes to clear
)
{
    if(!InRange(startOffset, size))
        return FALSE;
    memset(&s_nv[startOffset], 0xff, size);
    return TRUE;
}

//***_plat__NvMemoryMove()
// Function: Move a chunk of NV memory from source to destination. The ranges
// may overlap.
LIB_EXPORT int _plat__NvMemoryMove(unsigned int sourceOffset,  // IN: source offset
                                   unsigned int destOffset,  // IN: destination offset
                                   unsigned int size  // IN: size of data being moved
)
{
    if(!InRange(sourceOffset, size) || !InRange(destOffset, size))
        return FALSE;
    memmove(&s_nv[destOffset], &s_nv[sourceOffset], size);
    return TRUE;
}

//***_plat__NvCommit()
// The memory is the only copy the TPM has, so there is nothing for the TPM to
// write it to. The hypervisor carries it across a power cycle of its own
// accord, by PlatformNvExport() and PlatformNvImport().
//  Return Type: int
//  0       NV write success
LIB_EXPORT int _plat__NvCommit(void)
{
    return 0;
}

//*** PlatformNvExport()
// Copies the whole block of NV memory out, for the hypervisor to save. 'size'
// must be the size of the block, which is NV_MEMORY_SIZE.
//  Return Type: int
//      TRUE(1)         the block was copied out
//      FALSE(0)        'size' is not the size of the block
int PlatformNvExport(void* data, unsigned int size)
{
    if(size != NV_MEMORY_SIZE)
        return FALSE;
    memcpy(data, s_nv, NV_MEMORY_SIZE);
    return TRUE;
}

//*** PlatformNvImport()
// Writes a saved block of NV memory in, and records that the next power on is
// to resume from it rather than manufacture the TPM afresh. 'size' must be the
// size of the block.
//  Return Type: int
//      TRUE(1)         the block was written and the next power on resumes
//      FALSE(0)        'size' is not the size of the block; nothing changed
int PlatformNvImport(const void* data, unsigned int size)
{
    if(size != NV_MEMORY_SIZE)
        return FALSE;
    memcpy(s_nv, data, NV_MEMORY_SIZE);
    s_nvRestoring = TRUE;
    return TRUE;
}

//*** PlatformNvMarkRestoring()
// Records that the next power on is to resume from the block as it stands, for
// the hypervisor that has written the block's memory itself in place of handing
// the bytes to PlatformNvImport().
void PlatformNvMarkRestoring(void)
{
    s_nvRestoring = TRUE;
}

//*** PlatformNvRestoring()
// Whether the next power on is to resume from the block rather than erase it
// and manufacture the TPM afresh.
int PlatformNvRestoring(void)
{
    return s_nvRestoring;
}

//*** PlatformNvClearRestoring()
// Forgets that a power on is to resume, so that a later one manufactures afresh
// unless it is marked again. Power on calls it once it has taken the block up.
void PlatformNvClearRestoring(void)
{
    s_nvRestoring = FALSE;
}

//***_plat__TearDown
// Notifies the platform that TPM_TearDown was called. What the TPM keeps is
// erased at the next power on, and nothing else is kept.
LIB_EXPORT void _plat__TearDown(void)
{
}
