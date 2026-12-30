//** Introduction
//
// Answering the requests the hypervisor makes through the mailbox.
//
// Each request is carried out by the platform entry point that does what it
// asks, with its input from the mailbox. A command is the one request whose
// answer the guest sees: its response is written into the response buffer in
// the window, and the register that started it is cleared, which is how the
// guest learns that the response is there.

#include "Tpm.h"

#include <Ipp/IppDispatch.h>

#include "Enclave.h"
#include "PlatformInternal.h"
#include "TpmPlatform.h"

// The size of the header of a response: tag, size and code.
#define HEADER_SIZE 10

// The hypervisor sizes the buffers it presents by these.
_Static_assert(ENCLAVE_LARGEST_COMMAND == MAX_COMMAND_SIZE, "largest command");
_Static_assert(ENCLAVE_LARGEST_RESPONSE == MAX_RESPONSE_SIZE, "largest response");

// The response to a command, as the TPM writes it. It is copied into the window
// once complete, so the TPM never reads back what it wrote from memory the guest
// can write to.
static unsigned char s_response[MAX_RESPONSE_SIZE];

// A line of the log as it is written.
typedef struct
{
    char     text[160];
    uint32_t size;
} Line;

// Appends text, as much of it as the line holds.
static void Append(Line* line, const char* text)
{
    while(*text != '\0' && line->size < sizeof(line->text))
        line->text[line->size++] = *text++;
}

// Appends a number in decimal.
static void AppendNumber(Line* line, uint32_t value)
{
    char digits[10];
    int  count = 0;
    //
    do
    {
        digits[count++] = (char)('0' + value % 10);
        value /= 10;
    } while(value != 0);
    while(count > 0 && line->size < sizeof(line->text))
        line->text[line->size++] = digits[--count];
}

// Powers the TPM on, keeping its time by the rate in the mailbox and taking its
// cancel flag from there, and logs what came of it.
static TPM_RC PowerOn(EnclaveMailbox* mailbox, EnclaveLogger* log)
{
    // Why the TPM is not running, by the step of powering on that failed.
    static const char* const failures[] = {
        [TPM_PLATFORM_NO_CRYPTOGRAPHY] = "the processor runs no generation of its cryptography",
        [TPM_PLATFORM_NOT_MANUFACTURED] = "it could not be manufactured",
        [TPM_PLATFORM_NOT_INITIALIZED]  = "it failed as it was initialized",
        [TPM_PLATFORM_NOT_STARTED]      = "it did not accept TPM2_Startup"};
    TpmPlatformSources sources = {NULL, mailbox->ticksPerSecond, NULL, &mailbox->cancel};
    Line               line    = {{0}, 0};
    TpmPlatformStatus  status;
    //
    if(mailbox->ticksPerSecond == 0)
        return TPM_RC_VALUE;
    TpmPlatformConfigure(&sources);
    status = TpmPlatformPowerOn();
    if(status == TPM_PLATFORM_RUNNING)
    {
        Append(&line, "TPM running, computing with the generation for ");
        Append(&line, IppSelectedGeneration() == IPP_GENERATION_AVX512 ? "AVX-512" : "AVX2");
    }
    else
    {
        Append(&line, "TPM not running: ");
        Append(&line, failures[status]);
    }
    log(line.text, line.size);
    return status == TPM_PLATFORM_RUNNING ? TPM_RC_SUCCESS : TPM_RC_FAILURE;
}

// Runs the command in the mailbox, writes its response into the response buffer
// in the window, and ends the command by clearing the register that started it.
// A response larger than the buffer is replaced with one that says so.
static TPM_RC Execute(EnclaveMailbox* mailbox, unsigned char* window, uint32_t windowSize)
{
    uint32_t       offset   = mailbox->responseOffset;
    uint32_t       capacity = mailbox->responseCapacity;
    uint32_t       start    = mailbox->startOffset;
    uint32_t       size     = sizeof(s_response);
    unsigned char* response = s_response;
    //
    // The response buffer and the register are where the hypervisor says, which
    // is checked all the same: a mistake there would be a write anywhere in the
    // window, the registers the guest reads among them.
    if(offset > windowSize || capacity > windowSize - offset || capacity < HEADER_SIZE
       || start > windowSize - sizeof(uint32_t) || start % sizeof(uint32_t) != 0
       || (start + sizeof(uint32_t) > offset && start < offset + capacity))
        return TPM_RC_VALUE;
    TpmPlatformExecute(mailbox->inputSize, mailbox->input, &size, &response);
    if(size > capacity)
    {
        TPM_ST tag  = TPM_ST_NO_SESSIONS;
        TPM_RC code = TPM_RC_SIZE;
        BYTE*  at   = response;
        INT32  left = HEADER_SIZE;
        //
        size = HEADER_SIZE;
        UINT16_Marshal(&tag, &at, &left);
        UINT32_Marshal(&size, &at, &left);
        UINT32_Marshal(&code, &at, &left);
    }
    MemoryCopy(window + offset, response, size);
    mailbox->responseSize = size;
    // The processor makes stores to memory that is cached visible in the order
    // they are made, so the guest that sees the register clear sees the response
    // too. The release keeps the compiler from moving the response after it.
    __atomic_store_n((uint32_t*)(window + start), 0, __ATOMIC_RELEASE);
    return TPM_RC_SUCCESS;
}

// Logs where the TPM failed.
static void LogFailure(EnclaveLogger* log)
{
    Line line = {{0}, 0};
    //
    Append(&line, "TPM failed");
#if FAIL_TRACE
    if(s_failFunctionName != NULL)
    {
        Append(&line, " in ");
        Append(&line, s_failFunctionName);
    }
#endif
    Append(&line, " at line ");
    AppendNumber(&line, s_failLine);
    Append(&line, ", code ");
    AppendNumber(&line, s_failCode);
    log(line.text, line.size);
}

//*** EnclaveServe()
// Answers the request in the mailbox.
void EnclaveServe(EnclaveMailbox* mailbox,
                  unsigned char*  window,
                  uint32_t        windowSize,
                  EnclaveLogger*  log)
{
    int    failed = g_inFailureMode;
    TPM_RC status;
    //
    if(mailbox->inputSize > sizeof(mailbox->input))
        status = TPM_RC_SIZE;
    else
        switch(mailbox->request)
        {
            case ENCLAVE_REQUEST_INIT:
                failed = FALSE;
                // The hypervisor has written the saved block into the TPM's NV
                // memory itself; this makes the power on resume from it.
                if(mailbox->restore)
                    PlatformNvMarkRestoring();
                status = PowerOn(mailbox, log);
                break;
            case ENCLAVE_REQUEST_ALLOCATE_PCRS:
                status = TpmPlatformAllocatePcrs(mailbox->input, mailbox->inputSize);
                break;
            case ENCLAVE_REQUEST_IMPORT_PCRS:
                status = TpmPlatformImportPcrs(mailbox->input, mailbox->inputSize);
                break;
            case ENCLAVE_REQUEST_LOCKDOWN:
                status = TpmPlatformLockdown(mailbox->input, mailbox->inputSize);
                break;
            case ENCLAVE_REQUEST_EXECUTE:
                status = Execute(mailbox, window, windowSize);
                break;
            default:
                status = TPM_RC_COMMAND_CODE;
                break;
        }
    mailbox->status = status;
    if(!failed && g_inFailureMode)
        LogFailure(log);
}
