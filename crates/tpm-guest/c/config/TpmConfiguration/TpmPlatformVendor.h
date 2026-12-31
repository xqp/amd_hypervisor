// What the TPM reports of who made it and which version it is.
//
// These are reported by the platform and not compiled into the TPM, because a
// platform's identity is its own. They are collected here, beside the TPM's
// other configuration, so the identity this TPM reports is set in one place.

#ifndef _TPM_PLATFORM_VENDOR_H_
#define _TPM_PLATFORM_VENDOR_H_

#define MANUFACTURER    "AMD "
#define VENDOR_STRING_1 "AMD "
#define VENDOR_STRING_2 "\0\0\0\0"
#define VENDOR_STRING_3 "\0\0\0\0"
#define VENDOR_STRING_4 "\0\0\0\0"
#define FIRMWARE_V1     (0x0003005E)
#define FIRMWARE_V2     (0x00020005)
#define SVN             10
#define MAX_SVN         255

// The TPM Type reported by TPM_PT_VENDOR_TPM_TYPE.
#define TPM_TYPE        5

#endif // _TPM_PLATFORM_VENDOR_H_
