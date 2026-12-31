// The specification and platform-profile versions this TPM reports.
//
// Two groups, both reported through getCapability's fixed properties:
//
// - TPM_SPEC_* is the TPM 2.0 specification this reference implementation is,
//   reported as TPM_PT_FAMILY_INDICATOR, TPM_PT_LEVEL, TPM_PT_REVISION,
//   TPM_PT_YEAR and TPM_PT_DAY_OF_YEAR. It describes the code, so it is the
//   reference's, left unchanged.
//
// - PLATFORM_* is the PC Client platform TPM profile this TPM claims to
//   implement, reported as TPM_PT_PS_FAMILY_INDICATOR, TPM_PT_PS_LEVEL,
//   TPM_PT_PS_REVISION, TPM_PT_PS_YEAR and TPM_PT_PS_DAY_OF_YEAR. This is the
//   platform's own identity, so it belongs with this TPM's configuration. The
//   values below are the machine's: what its own fTPM reports for these
//   properties, so the TPM presented matches the one being replaced.
//
// This file shadows the reference's VendorInfo.h, which the include path
// searches after this one.

#ifndef _VENDORINFO_H
#define _VENDORINFO_H

#define TPM_SPEC_FAMILY      (0x322E3000)
#define TPM_SPEC_LEVEL       (00)
#define TPM_SPEC_VERSION     (183)
#define TPM_SPEC_YEAR        (2024)
#define TPM_SPEC_DAY_OF_YEAR (25)
#define MAX_VENDOR_PROPERTY  (1)

#define PLATFORM_FAMILY      (0x322E3000)
#define PLATFORM_LEVEL       (0)
#define PLATFORM_VERSION     (261)
#define PLATFORM_YEAR        (2021)
#define PLATFORM_DAY_OF_YEAR (28)

#endif
