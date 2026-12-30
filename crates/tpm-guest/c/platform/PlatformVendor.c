//** Introduction
//
// What the TPM reports of who made it and which version it is.
//
// These are reported by the platform and not compiled into the TPM, because a
// platform's identity is its own. They are the identifiers the reference
// implementation's platform reports.

#include "Tpm.h"

#define MANUFACTURER    "AMD "
#define VENDOR_STRING_1 "AMD "
#define VENDOR_STRING_2 "\0\0\0\0"
#define VENDOR_STRING_3 "\0\0\0\0"
#define VENDOR_STRING_4 "\0\0\0\0"
#define FIRMWARE_V1     (0x0003005E)
#define FIRMWARE_V2     (0x00020005)
#define SVN             10
#define MAX_SVN         255

// The four characters, as the number the TPM reports them as.
static uint32_t StringToUint32(const char s[4])
{
    const uint8_t* b = (const uint8_t*)s;  // Avoid promotion to a signed integer type
    return (((uint32_t)b[0] << 8 | b[1]) << 8 | b[2]) << 8 | b[3];
}

//*** _plat__GetManufacturerCapabilityCode()
// Return the 4 character Manufacturer Capability code.
LIB_EXPORT uint32_t _plat__GetManufacturerCapabilityCode(void)
{
    return StringToUint32(MANUFACTURER);
}

//*** _plat__GetVendorCapabilityCode()
// Return the 4 character VendorStrings for Capabilities. Index is ONE-BASED, and
// may be in the range [1,4] inclusive. Any other index returns all zeros.
LIB_EXPORT uint32_t _plat__GetVendorCapabilityCode(int index)
{
    switch(index)
    {
        case 1:
            return StringToUint32(VENDOR_STRING_1);
        case 2:
            return StringToUint32(VENDOR_STRING_2);
        case 3:
            return StringToUint32(VENDOR_STRING_3);
        case 4:
            return StringToUint32(VENDOR_STRING_4);
    }
    return 0;
}

//*** _plat__GetTpmFirmwareVersionHigh()
// Return the most-significant 32-bits of the TPM Firmware Version reported by
// getCapability.
LIB_EXPORT uint32_t _plat__GetTpmFirmwareVersionHigh(void)
{
    return FIRMWARE_V1;
}

//*** _plat__GetTpmFirmwareVersionLow()
// Return the least-significant 32-bits of the TPM Firmware Version reported by
// getCapability.
LIB_EXPORT uint32_t _plat__GetTpmFirmwareVersionLow(void)
{
    return FIRMWARE_V2;
}

//*** _plat__GetTpmFirmwareSvn()
// Return the TPM Firmware SVN reported by getCapability.
LIB_EXPORT uint16_t _plat__GetTpmFirmwareSvn(void)
{
    return SVN;
}

//*** _plat__GetTpmFirmwareMaxSvn()
// Return the TPM Firmware maximum SVN reported by getCapability.
LIB_EXPORT uint16_t _plat__GetTpmFirmwareMaxSvn(void)
{
    return MAX_SVN;
}

//*** _plat__GetTpmType()
// Return the TPM Type returned by TPM_PT_VENDOR_TPM_TYPE.
LIB_EXPORT uint32_t _plat__GetTpmType(void)
{
    return 1;
}
