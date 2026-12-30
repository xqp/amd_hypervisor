//** Introduction
//
// What the parts of the platform ask of each other: each keeps its own state,
// and each is put back to how it is at power on by the call that is its own.

#ifndef PLATFORM_INTERNAL_H
#define PLATFORM_INTERNAL_H

#include "TpmPlatform.h"

// Where the platform gets its time and entropy from, and the flag that cancels a
// command, as chosen by the caller.
extern TpmPlatformSources PlatformSources;

// Erases the memory the TPM keeps its state in, as a power cycle does.
void PlatformNvErase(void);

// Copies the whole block of NV memory out, for the hypervisor to save across a
// power cycle. 'size' must be the size of the block. Returns whether it did.
int PlatformNvExport(void* data, unsigned int size);

// Writes a saved block of NV memory in and records that the next power on is to
// resume from it rather than manufacture the TPM afresh. 'size' must be the size
// of the block. Returns whether it did.
int PlatformNvImport(const void* data, unsigned int size);

// Records that the next power on is to resume from the block as it stands, for
// the hypervisor that has written the block's memory itself.
void PlatformNvMarkRestoring(void);

// Whether the next power on is to resume from the block rather than erase it and
// manufacture the TPM afresh.
int PlatformNvRestoring(void);

// Forgets that a power on is to resume. Power on calls it once it has taken the
// block up, so a later one manufactures afresh unless it is marked again.
void PlatformNvClearRestoring(void);

// Starts the TPM's clock at zero, as a power cycle does, and records that the
// clock was reset and stopped.
void PlatformClockReset(void);

// Forgets what the entropy source last produced.
void PlatformEntropyReset(void);

// Where a jump returns to: what PlatformSetJump() saved.
typedef struct
{
    uint64_t rbx, rbp, rdi, rsi, r12, r13, r14, r15;
    uint64_t rsp;  // the stack pointer of the caller of PlatformSetJump()
    uint64_t rip;  // the address PlatformSetJump() returns to
    uint32_t mxcsr;
    uint16_t fpcw;
    uint8_t  xmm[10][16] __attribute__((aligned(16)));  // xmm6 to xmm15
} PlatformJump;

// Saves where the caller is in 'jump' and returns zero; returns one again when
// PlatformLongJump() jumps to 'jump'. Like setjmp(), what the caller changes in
// its own variables after the call is lost when it returns the second time.
int PlatformSetJump(PlatformJump* jump) __attribute__((returns_twice));

// Returns from the PlatformSetJump() that saved 'jump', whose caller must still
// be running.
__attribute__((noreturn)) void PlatformLongJump(const PlatformJump* jump);

// Where a failure of the TPM returns to. Whatever calls into the TPM sets it
// first.
extern PlatformJump PlatformFailure;

#endif  // PLATFORM_INTERNAL_H
